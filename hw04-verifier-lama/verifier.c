#include "byterun.h"

#include <stdlib.h>
#include <string.h>

// Все флаги разметки байтов кода храним в одном массиве
enum {
    FLAG_REACHABLE = 1u << 0,
    FLAG_START     = 1u << 1,
    FLAG_MID       = 1u << 2
};

// Состояние стека перед инструкцией.
// ref_mask помечает слоты со ссылками от LDA, чтобы в STA понимать, снимать 2 элемента или 3
typedef struct {
    int depth;
    uint64_t ref_mask;
} stack_state;

typedef struct {
    uint32_t entry_ip;
    bool is_cbegin;
    int32_t nargs;
    int32_t nlocals;
    int max_stack;
} func_info;

typedef struct {
    uint8_t *flags;
    stack_state *states;
    int *owner_func;
    int *func_id_at;
    func_info *funcs;
    uint32_t *worklist;
    size_t sp;
    int func_count;
} verify_ctx;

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
    if (pos < 0 || pos >= 64) return false;
    return (st.ref_mask & (1ULL << pos)) != 0;
}

static inline void slot_set_ref(stack_state *st, int pos, bool is_ref, uint32_t ip) {
    if (pos < 0) return;
    if (pos >= 64) {
        if (is_ref) {
            vm_error("LDA on stack depth %d (>= 64) is not supported at offset 0x%x", pos + 1, ip);
        }
        return;
    }
    if (is_ref) st->ref_mask |= (1ULL << pos);
    else st->ref_mask &= ~(1ULL << pos);
}

// Проверяем, что функция начинается с BEGIN/CBEGIN, и сохраняем её параметры
static int register_func(const bytefile *bf, verify_ctx *ctx, uint32_t entry_ip,
                         int32_t expected_args, bool is_direct_call, uint32_t caller_ip) {
    int fid = ctx->func_id_at[entry_ip];
    if (fid == -1) {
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

        // Иначе не влезет в младшее полуслово при упаковке
        if (nlocals > 0xFFFF) {
            vm_error("Too many locals (%d) in BEGIN at offset 0x%x", nlocals, entry_ip);
        }

        fid = ctx->func_count++;
        ctx->func_id_at[entry_ip] = fid;
        ctx->funcs[fid].entry_ip = entry_ip;
        ctx->funcs[fid].is_cbegin = (op == OP_CBEGIN);
        ctx->funcs[fid].nargs = nargs;
        ctx->funcs[fid].nlocals = nlocals;
        ctx->funcs[fid].max_stack = 0;
    }

    func_info *fn = &ctx->funcs[fid];
    if (is_direct_call && fn->is_cbegin) {
        vm_error("Direct CALL at 0x%x to closure function CBEGIN at 0x%x", caller_ip, entry_ip);
    }
    if (expected_args != -1 && fn->nargs != expected_args) {
        vm_error("Arity mismatch for function 0x%x called at 0x%x: expected %d, got %d",
                 entry_ip, caller_ip, fn->nargs, expected_args);
    }
    return fid;
}

static void check_var_access(const bytefile *bf, const func_info *fn,
                             uint8_t loc, int32_t idx, uint32_t insn_ip) {
    check_non_negative(idx, "variable index", insn_ip);

    switch (loc) {
        case VAR_GLOBAL:
            if ((uint32_t)idx >= bf->global_area_size) {
                vm_error("Global variable index %d out of bounds at offset 0x%x", idx, insn_ip);
            }
            break;
        case VAR_LOCAL:
            if (idx >= fn->nlocals) {
                vm_error("Local variable index %d out of bounds at offset 0x%x", idx, insn_ip);
            }
            break;
        case VAR_ARG:
            if (idx >= fn->nargs) {
                vm_error("Argument index %d out of bounds at offset 0x%x", idx, insn_ip);
            }
            break;
        case VAR_CLOSURE:
            if (!fn->is_cbegin) {
                vm_error("Closure variable access in non-closure function at offset 0x%x", insn_ip);
            }
            break;
        default:
            vm_error("Unknown variable location %u at offset 0x%x", (unsigned)loc, insn_ip);
    }
}

// Помечаем до добавления в стек, а если адрес уже посещали - сверяем глубину стека
static inline void mark_and_propagate(verify_ctx *ctx, uint32_t target_ip, int func_id,
                                      stack_state st, bool is_func_entry, uint32_t from_ip) {
    uint32_t entry_ip = ctx->funcs[func_id].entry_ip;
    if (!is_func_entry && target_ip == entry_ip) {
        vm_error("Jump or fallthrough to function entry 0x%x from 0x%x", target_ip, from_ip);
    }
    if (ctx->flags[target_ip] & FLAG_MID) {
        vm_error("Jump into the middle of instruction at offset 0x%x (from 0x%x)", target_ip, from_ip);
    }

    if (!(ctx->flags[target_ip] & FLAG_REACHABLE)) {
        ctx->flags[target_ip] |= FLAG_REACHABLE;
        ctx->owner_func[target_ip] = func_id;
        ctx->states[target_ip] = st;
        ctx->worklist[ctx->sp++] = target_ip;
    } else {
        if (ctx->owner_func[target_ip] != func_id) {
            vm_error("Control flow merge between different functions at 0x%x (from 0x%x)",
                     target_ip, from_ip);
        }
        if (ctx->states[target_ip].depth != st.depth) {
            vm_error("Stack depth mismatch at control flow merge 0x%x: %d vs %d (from 0x%x)",
                     target_ip, ctx->states[target_ip].depth, st.depth, from_ip);
        }
        if (ctx->states[target_ip].ref_mask != st.ref_mask) {
            vm_error("Stack reference mask mismatch at control flow merge 0x%x (from 0x%x)",
                     target_ip, from_ip);
        }
    }
}

// Обходит достижимый код от публичных символов, проверяет стек и патчит [c]begin
uint32_t verify_bytecode(bytefile *bf) {
    uint32_t code_size = bf->code_size;

    verify_ctx ctx = {0};
    ctx.flags = (uint8_t *)checked_calloc(code_size, sizeof(uint8_t));
    ctx.states = (stack_state *)checked_malloc((size_t)code_size * sizeof(stack_state));
    ctx.owner_func = (int *)checked_malloc((size_t)code_size * sizeof(int));
    ctx.func_id_at = (int *)checked_malloc((size_t)code_size * sizeof(int));
    ctx.funcs = (func_info *)checked_malloc((size_t)code_size * sizeof(func_info));
    ctx.worklist = (uint32_t *)checked_malloc((size_t)code_size * sizeof(uint32_t));

    for (uint32_t i = 0; i < code_size; ++i) {
        ctx.states[i].depth = -1;
        ctx.states[i].ref_mask = 0;
        ctx.owner_func[i] = -1;
        ctx.func_id_at[i] = -1;
    }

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

        int fid = register_func(bf, &ctx, pub_off, exp_args, is_main, pub_off);
        mark_and_propagate(&ctx, pub_off, fid, empty_stack, true, pub_off);
    }

    if (!found_main) {
        vm_error("Public function 'main' not found");
    }

    while (ctx.sp > 0) {
        uint32_t ip = ctx.worklist[--ctx.sp];
        int fid = ctx.owner_func[ip];

        if (ctx.flags[ip] & FLAG_MID) {
            vm_error("Jump into the middle of instruction at offset 0x%x", ip);
        }
        ctx.flags[ip] |= FLAG_START;

        stack_state cur_st = ctx.states[ip];
        int cur_depth = cur_st.depth;
        if (cur_depth > ctx.funcs[fid].max_stack) {
            ctx.funcs[fid].max_stack = cur_depth;
        }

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
            check_var_access(bf, &ctx.funcs[fid], l, idx, ip);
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
                    temp_extra = 1; // место под тег перед Bsexp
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
                    if (ip != ctx.funcs[fid].entry_ip) {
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
                        check_var_access(bf, &ctx.funcs[fid], loc, idx, ip);
                    }

                    int callee_id = register_func(bf, &ctx, tgt, -1, false, ip);
                    mark_and_propagate(&ctx, tgt, callee_id, empty_stack, true, ip);

                    push_cnt = 1;
                    temp_extra = n + 1; // на стеке временно собираются аргументы для Bclosure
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

                    int callee_id = register_func(bf, &ctx, tgt, nargs, true, ip);
                    mark_and_propagate(&ctx, tgt, callee_id, empty_stack, true, ip);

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
            if (ctx.flags[inner] != 0) {
                vm_error("Jump into the middle of instruction at offset 0x%x", ip);
            }
            ctx.flags[inner] |= FLAG_MID;
        }

        if (cur_depth < pop_cnt) {
            vm_error("Operand stack underflow at offset 0x%x: depth is %d, instruction pops %d",
                     ip, cur_depth, pop_cnt);
        }

        int peak_depth = cur_depth + temp_extra;
        int next_depth = cur_depth - pop_cnt + push_cnt;

        if (peak_depth > ctx.funcs[fid].max_stack) ctx.funcs[fid].max_stack = peak_depth;
        if (next_depth > ctx.funcs[fid].max_stack) ctx.funcs[fid].max_stack = next_depth;

        stack_state next_st = cur_st;
        next_st.depth = next_depth;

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
        } else if (next_depth < 64) {
            next_st.ref_mask &= (1ULL << next_depth) - 1ULL;
        }

        if (has_jump) {
            mark_and_propagate(&ctx, jump_target, fid, next_st, false, ip);
        }

        if (falls_through) {
            if (cursor >= code_size) {
                vm_error("Control flow falls off the end of bytecode at offset 0x%x", ip);
            }
            mark_and_propagate(&ctx, cursor, fid, next_st, false, ip);
        }
    }

    // Записываем посчитанную глубину стека в старшее полуслово второго параметра [c]begin
    for (int i = 0; i < ctx.func_count; ++i) {
        uint32_t entry = ctx.funcs[i].entry_ip;
        int req_depth = ctx.funcs[i].max_stack;
        int32_t nlocals = ctx.funcs[i].nlocals;

        if (req_depth > 0xFFFF) {
            vm_error("Function at 0x%x requires stack depth %d exceeding 16-bit half-word",
                     entry, req_depth);
        }

        uint32_t packed = ((uint32_t)req_depth << 16) | ((uint32_t)nlocals & 0xFFFFu);
        memcpy(bf->code_ptr + entry + 5, &packed, sizeof(uint32_t));
    }

    free(ctx.flags);
    free(ctx.states);
    free(ctx.owner_func);
    free(ctx.func_id_at);
    free(ctx.funcs);
    free(ctx.worklist);

    return main_offset;
}