#include "byterun.h"

#include <stdlib.h>
#include <string.h>

enum {
    FLAG_REACHABLE = 1u << 0,
    FLAG_START     = 1u << 1,
    FLAG_MID       = 1u << 2,
    FLAG_FUNC      = 1u << 3,
    FLAG_CBEGIN    = 1u << 4
};

typedef struct {
    int16_t depth;
    uint32_t ref_mask;
} stack_state;

// Единая компактная запись на байт кода
typedef struct {
    uint8_t  flags;
    uint8_t  pad;
    int16_t  depth;      // глубина стека перед инструкцией
    uint32_t entry_ip;   // смещение начала функции, которой принадлежит инструкция
    uint32_t ref_mask;   // битовая маска ссылок от LDA на стеке
    int16_t  nargs;      // для точки входа функции: число аргументов
    uint16_t nlocals;    // для точки входа функции: число локальных переменных
} byte_info;

static inline uint8_t read_byte(const bytefile *bf, uint32_t *cursor, uint32_t insn_ip) {
    if (*cursor >= bf->code_size) {
        vm_error("Unexpected end of bytecode at offset 0x%x (code size: %u)",
                 insn_ip, bf->code_size);
    }
    return bf->code_ptr[(*cursor)++];
}

static inline int32_t read_int32(const bytefile *bf, uint32_t *cursor, uint32_t insn_ip) {
    if ((uint64_t)(*cursor) + sizeof(int32_t) > bf->code_size) {
        vm_error("Unexpected end of bytecode while reading int32 at offset 0x%x (code size: %u)",
                 insn_ip, bf->code_size);
    }
    int32_t value;
    memcpy(&value, bf->code_ptr + *cursor, sizeof(value));
    *cursor += (uint32_t)sizeof(int32_t);
    return value;
}

static inline const char *get_string(const bytefile *bf, int32_t pos, uint32_t insn_ip) {
    if (pos < 0 || (uint32_t)pos >= bf->stringtab_size) {
        vm_error("String offset %d out of bounds at instruction offset 0x%x", pos, insn_ip);
    }
    return &bf->string_ptr[pos];
}

static inline uint32_t check_target(const bytefile *bf, int32_t target, uint32_t insn_ip) {
    if (target < 0 || (uint32_t)target >= bf->code_size) {
        vm_error("Control-flow target %d out of bounds at instruction offset 0x%x",
                 target, insn_ip);
    }
    return (uint32_t)target;
}

static inline void check_non_negative(int32_t val, const char *what, uint32_t insn_ip) {
    if (val < 0) {
        vm_error("Negative %s %d at offset 0x%x", what, val, insn_ip);
    }
}

static inline bool slot_is_ref(stack_state st, int pos) {
    if (pos < 0 || pos >= 32) return false;
    return (st.ref_mask & (1u << pos)) != 0;
}

static inline void slot_set_ref(stack_state *st, int pos, bool is_ref, uint32_t ip) {
    if (pos < 0) return;
    if (pos >= 32) {
        if (is_ref) {
            vm_error("LDA on stack depth %d (>= 32) is not supported at offset 0x%x", pos + 1, ip);
        }
        return;
    }
    if (is_ref) st->ref_mask |= (1u << pos);
    else st->ref_mask &= ~(1u << pos);
}

static inline void update_max_stack(const bytefile *bf, uint32_t entry_ip, int depth) {
    uint16_t cur_max;
    memcpy(&cur_max, bf->code_ptr + entry_ip + 7, sizeof(uint16_t));
    if (depth > (int)cur_max) {
        if (depth > 0xFFFF) {
            vm_error("Function at 0x%x requires stack depth %d exceeding 16-bit half-word",
                     entry_ip, depth);
        }
        uint16_t new_max = (uint16_t)depth;
        memcpy(bf->code_ptr + entry_ip + 7, &new_max, sizeof(uint16_t));
    }
}

// Проверяем заголовок функции (BEGIN/CBEGIN) на месте и сохраняем метаданные прямо в info[entry_ip]
static void ensure_func(bytefile *bf, byte_info *info, uint32_t entry_ip,
                        int32_t expected_args, bool is_direct_call, uint32_t caller_ip) {
    if (!(info[entry_ip].flags & FLAG_FUNC)) {
        uint32_t cursor = entry_ip;
        uint8_t op = read_byte(bf, &cursor, entry_ip);
        if (op != OP_BEGIN && op != OP_CBEGIN) {
            vm_error("Function at 0x%x does not start with BEGIN/CBEGIN (opcode 0x%02x)",
                     entry_ip, op);
        }
        int32_t nargs = read_int32(bf, &cursor, entry_ip);
        int32_t nlocals = read_int32(bf, &cursor, entry_ip);
        check_non_negative(nargs, "nargs", entry_ip);
        check_non_negative(nlocals, "nlocals", entry_ip);

        if (nargs > 0x7FFF) {
            vm_error("Too many arguments (%d) in BEGIN at offset 0x%x", nargs, entry_ip);
        }
        if (nlocals > 0xFFFF) {
            vm_error("Too many locals (%d) in BEGIN at offset 0x%x", nlocals, entry_ip);
        }

        info[entry_ip].flags |= FLAG_FUNC | (op == OP_CBEGIN ? FLAG_CBEGIN : 0);
        info[entry_ip].nargs = (int16_t)nargs;
        info[entry_ip].nlocals = (uint16_t)nlocals;

        // Сразу обнуляем старшее полуслово параметра nlocals в байткоде (там будем копить max_stack)
        uint32_t packed = (uint32_t)nlocals & 0xFFFFu;
        memcpy(bf->code_ptr + entry_ip + 5, &packed, sizeof(uint32_t));
    }

    if (is_direct_call && (info[entry_ip].flags & FLAG_CBEGIN)) {
        vm_error("Direct CALL at 0x%x to closure function CBEGIN at 0x%x", caller_ip, entry_ip);
    }
    if (expected_args != -1 && info[entry_ip].nargs != expected_args) {
        vm_error("Arity mismatch for function 0x%x called at 0x%x: expected %d, got %d",
                 entry_ip, caller_ip, (int)info[entry_ip].nargs, expected_args);
    }
}

static void check_var_access(const bytefile *bf, const byte_info *fn_info,
                             uint8_t loc, int32_t idx, uint32_t insn_ip) {
    check_non_negative(idx, "variable index", insn_ip);

    switch (loc) {
        case VAR_GLOBAL:
            if ((uint32_t)idx >= bf->global_area_size) {
                vm_error("Global variable index %d out of bounds at offset 0x%x", idx, insn_ip);
            }
            break;
        case VAR_LOCAL:
            if (idx >= (int32_t)fn_info->nlocals) {
                vm_error("Local variable index %d out of bounds at offset 0x%x", idx, insn_ip);
            }
            break;
        case VAR_ARG:
            if (idx >= (int32_t)fn_info->nargs) {
                vm_error("Argument index %d out of bounds at offset 0x%x", idx, insn_ip);
            }
            break;
        case VAR_CLOSURE:
            if (!(fn_info->flags & FLAG_CBEGIN)) {
                vm_error("Closure variable access in non-closure function at offset 0x%x", insn_ip);
            }
            break;
        default:
            vm_error("Unknown variable location %u at offset 0x%x", (unsigned)loc, insn_ip);
    }
}

static inline void mark_and_propagate(byte_info *info, uint32_t *worklist, size_t *sp,
                                      uint32_t target_ip, uint32_t entry_ip,
                                      stack_state st, bool is_func_entry, uint32_t from_ip) {
    if (!is_func_entry && target_ip == entry_ip) {
        vm_error("Jump or fallthrough to function entry 0x%x from 0x%x", target_ip, from_ip);
    }
    if (info[target_ip].flags & FLAG_MID) {
        vm_error("Jump into the middle of instruction at offset 0x%x (from 0x%x)", target_ip, from_ip);
    }

    if (!(info[target_ip].flags & FLAG_REACHABLE)) {
        info[target_ip].flags |= FLAG_REACHABLE;
        info[target_ip].entry_ip = entry_ip;
        info[target_ip].depth = st.depth;
        info[target_ip].ref_mask = st.ref_mask;
        worklist[(*sp)++] = target_ip;
    } else {
        if (info[target_ip].entry_ip != entry_ip) {
            vm_error("Control flow merge between different functions at 0x%x (from 0x%x)",
                     target_ip, from_ip);
        }
        if (info[target_ip].depth != st.depth) {
            vm_error("Stack depth mismatch at control flow merge 0x%x: %d vs %d (from 0x%x)",
                     target_ip, (int)info[target_ip].depth, (int)st.depth, from_ip);
        }
        if (info[target_ip].ref_mask != st.ref_mask) {
            vm_error("Stack reference mask mismatch at control flow merge 0x%x (from 0x%x)",
                     target_ip, from_ip);
        }
    }
}

// Однопроходное построение транзитивного замыкания графа потока управления в памяти ВМ
uint32_t verify_bytecode(bytefile *bf, void *info_buf, size_t info_buf_size,
                         void *worklist_buf, size_t worklist_buf_size) {
    uint32_t code_size = bf->code_size;

    if ((size_t)code_size * sizeof(byte_info) > info_buf_size ||
        (size_t)code_size * sizeof(uint32_t) > worklist_buf_size) {
        vm_error("Code size %u exceeds verifier buffer capacity", code_size);
    }

    byte_info *info = (byte_info *)info_buf;
    uint32_t *worklist = (uint32_t *)worklist_buf;
    size_t sp = 0;

    memset(info, 0, (size_t)code_size * sizeof(byte_info));

    bool found_main = false;
    uint32_t main_offset = 0;
    stack_state empty_stack = {0, 0};

    for (uint32_t i = 0; i < bf->public_symbols_number; ++i) {
        const char *name = get_public_name(bf, i);
        uint32_t pub_off = get_public_offset(bf, i);
        uint8_t flag = get_public_flag(bf, i);

        bool is_main = (strcmp(name, "main") == 0 && flag == 0);
        int32_t exp_args = is_main ? 2 : -1;
        if (is_main) {
            found_main = true;
            main_offset = pub_off;
        }

        ensure_func(bf, info, pub_off, exp_args, is_main, pub_off);
        mark_and_propagate(info, worklist, &sp, pub_off, pub_off, empty_stack, true, pub_off);
    }

    if (!found_main) {
        vm_error("Public function 'main' not found");
    }

    while (sp > 0) {
        uint32_t ip = worklist[--sp];
        uint32_t entry_ip = info[ip].entry_ip;

        if (info[ip].flags & FLAG_MID) {
            vm_error("Jump into the middle of instruction at offset 0x%x", ip);
        }
        info[ip].flags |= FLAG_START;

        stack_state cur_st = { info[ip].depth, info[ip].ref_mask };
        int cur_depth = cur_st.depth;
        update_max_stack(bf, entry_ip, cur_depth);

        uint32_t cursor = ip;
        uint8_t op = read_byte(bf, &cursor, ip);
        uint8_t h = (op & 0xF0u) >> 4;
        uint8_t l = op & 0x0Fu;

        int pop_cnt = 0;
        int push_cnt = 0;
        int temp_extra = 0;
        bool falls_through = true;
        bool has_jump = false;
        uint32_t jump_target = 0;

        if (h == H_BINOP) {
            if (l < BINOP_ADD || l > BINOP_OR) {
                vm_error("Unknown binary opcode 0x%02x at offset 0x%x", op, ip);
            }
            pop_cnt = 2;
            push_cnt = 1;
        } else if (h == H_LD || h == H_LDA || h == H_ST) {
            if (l > VAR_CLOSURE) {
                vm_error("Unknown variable location in opcode 0x%02x at offset 0x%x", op, ip);
            }
            int32_t idx = read_int32(bf, &cursor, ip);
            check_var_access(bf, &info[entry_ip], l, idx, ip);
            pop_cnt = (h == H_ST) ? 1 : 0;
            push_cnt = 1;
        } else if (h == H_PATT) {
            if (l > PATT_CLOSURE) {
                vm_error("Unknown pattern opcode 0x%02x at offset 0x%x", op, ip);
            }
            pop_cnt = (l == PATT_STRCMP) ? 2 : 1;
            push_cnt = 1;
        } else {
            switch (op) {
                case OP_CONST:
                    (void)read_int32(bf, &cursor, ip);
                    push_cnt = 1;
                    break;

                case OP_STRING:
                    (void)get_string(bf, read_int32(bf, &cursor, ip), ip);
                    push_cnt = 1;
                    break;

                case OP_SEXP: {
                    int32_t pos = read_int32(bf, &cursor, ip);
                    int32_t n = read_int32(bf, &cursor, ip);
                    (void)get_string(bf, pos, ip);
                    check_non_negative(n, "sexp arity", ip);
                    pop_cnt = n;
                    push_cnt = 1;
                    temp_extra = 1;
                    break;
                }

                case OP_STI:
                case OP_ELEM:
                    pop_cnt = 2;
                    push_cnt = 1;
                    break;

                case OP_STA:
                    if (cur_depth < 2) {
                        vm_error("Operand stack underflow at STA (0x%x): depth is %d", ip, cur_depth);
                    }
                    pop_cnt = slot_is_ref(cur_st, cur_depth - 2) ? 2 : 3;
                    push_cnt = 1;
                    break;

                case OP_JMP:
                    jump_target = check_target(bf, read_int32(bf, &cursor, ip), ip);
                    falls_through = false;
                    has_jump = true;
                    break;

                case OP_END:
                case OP_RET:
                    pop_cnt = 1;
                    falls_through = false;
                    break;

                case OP_DROP:  pop_cnt = 1; break;
                case OP_DUP:   pop_cnt = 1; push_cnt = 2; break;
                case OP_SWAP:  pop_cnt = 2; push_cnt = 2; break;

                case OP_CJMPZ:
                case OP_CJMPNZ:
                    jump_target = check_target(bf, read_int32(bf, &cursor, ip), ip);
                    pop_cnt = 1;
                    has_jump = true;
                    break;

                case OP_BEGIN:
                case OP_CBEGIN:
                    if (ip != entry_ip) {
                        vm_error("Unexpected BEGIN/CBEGIN inside function body at offset 0x%x", ip);
                    }
                    (void)read_int32(bf, &cursor, ip);
                    (void)read_int32(bf, &cursor, ip);
                    break;

                case OP_CLOSURE: {
                    uint32_t tgt = check_target(bf, read_int32(bf, &cursor, ip), ip);
                    int32_t n = read_int32(bf, &cursor, ip);
                    check_non_negative(n, "closure size", ip);

                    for (int32_t i = 0; i < n; ++i) {
                        uint8_t loc = read_byte(bf, &cursor, ip);
                        int32_t idx = read_int32(bf, &cursor, ip);
                        check_var_access(bf, &info[entry_ip], loc, idx, ip);
                    }

                    ensure_func(bf, info, tgt, -1, false, ip);
                    mark_and_propagate(info, worklist, &sp, tgt, tgt, empty_stack, true, ip);

                    push_cnt = 1;
                    temp_extra = n + 1;
                    break;
                }

                case OP_CALLC: {
                    int32_t nargs = read_int32(bf, &cursor, ip);
                    check_non_negative(nargs, "callc argc", ip);
                    pop_cnt = nargs + 1;
                    push_cnt = 1;
                    break;
                }

                case OP_CALL: {
                    uint32_t tgt = check_target(bf, read_int32(bf, &cursor, ip), ip);
                    int32_t nargs = read_int32(bf, &cursor, ip);
                    check_non_negative(nargs, "call argc", ip);

                    ensure_func(bf, info, tgt, nargs, true, ip);
                    mark_and_propagate(info, worklist, &sp, tgt, tgt, empty_stack, true, ip);

                    pop_cnt = nargs;
                    push_cnt = 1;
                    break;
                }

                case OP_TAG: {
                    int32_t pos = read_int32(bf, &cursor, ip);
                    int32_t n = read_int32(bf, &cursor, ip);
                    (void)get_string(bf, pos, ip);
                    check_non_negative(n, "tag arity", ip);
                    pop_cnt = 1;
                    push_cnt = 1;
                    break;
                }

                case OP_ARRAY: {
                    int32_t n = read_int32(bf, &cursor, ip);
                    check_non_negative(n, "array size", ip);
                    pop_cnt = 1;
                    push_cnt = 1;
                    break;
                }

                case OP_FAIL:
                    (void)read_int32(bf, &cursor, ip);
                    (void)read_int32(bf, &cursor, ip);
                    pop_cnt = 1;
                    falls_through = false;
                    break;

                case OP_LINE:
                    (void)read_int32(bf, &cursor, ip);
                    break;

                case OP_CALL_READ:
                    push_cnt = 1;
                    break;

                case OP_CALL_WRITE:
                case OP_CALL_LENGTH:
                case OP_CALL_STRING:
                    pop_cnt = 1;
                    push_cnt = 1;
                    break;

                case OP_CALL_ARRAY: {
                    int32_t n = read_int32(bf, &cursor, ip);
                    check_non_negative(n, "array size", ip);
                    pop_cnt = n;
                    push_cnt = 1;
                    break;
                }

                case OP_STOP:
                    falls_through = false;
                    break;

                default:
                    vm_error("Unknown opcode 0x%02x at offset 0x%x", op, ip);
            }
        }

        // Проверяем, что никто не прыгнул в середину текущей инструкции
        for (uint32_t inner = ip + 1; inner < cursor; ++inner) {
            if (info[inner].flags != 0) {
                vm_error("Jump into the middle of instruction at offset 0x%x", ip);
            }
            info[inner].flags |= FLAG_MID;
        }

        if (cur_depth < pop_cnt) {
            vm_error("Operand stack underflow at offset 0x%x: depth is %d, instruction pops %d",
                     ip, cur_depth, pop_cnt);
        }

        int peak_depth = cur_depth + temp_extra;
        int next_depth = cur_depth - pop_cnt + push_cnt;

        update_max_stack(bf, entry_ip, peak_depth);
        update_max_stack(bf, entry_ip, next_depth);

        stack_state next_st = cur_st;
        next_st.depth = (int16_t)next_depth;

        if (op == OP_DUP) {
            bool top_ref = slot_is_ref(cur_st, cur_depth - 1);
            slot_set_ref(&next_st, next_depth - 1, top_ref, ip);
        } else if (op == OP_SWAP) {
            bool top1 = slot_is_ref(cur_st, cur_depth - 1);
            bool top2 = slot_is_ref(cur_st, cur_depth - 2);
            slot_set_ref(&next_st, cur_depth - 2, top1, ip);
            slot_set_ref(&next_st, cur_depth - 1, top2, ip);
        } else if (push_cnt == 1) {
            slot_set_ref(&next_st, next_depth - 1, (h == H_LDA), ip);
        }

        if (next_depth <= 0) {
            next_st.ref_mask = 0;
        } else if (next_depth < 32) {
            next_st.ref_mask &= (1u << next_depth) - 1u;
        }

        if (has_jump) {
            mark_and_propagate(info, worklist, &sp, jump_target, entry_ip, next_st, false, ip);
        }

        if (falls_through) {
            if (cursor >= code_size) {
                vm_error("Control flow falls off the end of bytecode at offset 0x%x", ip);
            }
            mark_and_propagate(info, worklist, &sp, cursor, entry_ip, next_st, false, ip);
        }
    }

    return main_offset;
}