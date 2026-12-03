#define _GNU_SOURCE 1
#include "byterun.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "/home/lesnik/Documents/YP_VM/Lama/runtime/runtime_common.h"

// Костыль для сборщика мусора
// Гарантирует, что секции custom_data не сдохнет при агрессивной оптимизации
__asm__(
    ".global __start_custom_data\n"
    ".global __stop_custom_data\n"
    ".section .data\n"
    ".balign 8\n"
    "__start_custom_data:\n"
    "__stop_custom_data:\n"
    ".quad 0\n"
);

extern size_t __gc_stack_top;
extern size_t __gc_stack_bottom;
extern void __gc_init(void);

extern void *Bstring(aint *args);
extern void *Lstring(aint *args);
extern aint  Llength(void *p);
extern void *Belem(void *p, aint i);
extern void *Bsta(void *x, aint i, void *v);
extern void *Barray(aint *args, aint bn);
extern void *Bclosure(aint *args, aint bn);
extern aint  Lread(void);
extern aint  Lwrite(aint n);
extern void *Bsexp(aint *args, aint bn);
extern aint  LtagHash(char *s);
extern aint  Btag(void *d, aint t, aint n);
extern aint  Barray_patt(void *d, aint n);
extern aint  Bstring_patt(void *x, void *y);
extern aint  Bclosure_tag_patt(void *x);
extern aint  Bboxed_patt(void *x);
extern aint  Bunboxed_patt(void *x);
extern aint  Barray_tag_patt(void *x);
extern aint  Bstring_tag_patt(void *x);
extern aint  Bsexp_tag_patt(void *x);
extern void  Bmatch_failure(void *v, char *fname, aint line, aint col);

#define OPERAND_STACK_CAPACITY (256 * 1024)
#define CALL_STACK_CAPACITY    (64 * 1024)

// После верификации в цикле интерпретатора читаем байткод уже без проверок границ
static inline uint8_t read_byte_fast(const uint8_t *code, uint32_t *ip) {
    return code[(*ip)++];
}

static inline int32_t read_int32_fast(const uint8_t *code, uint32_t *ip) {
    int32_t val;
    memcpy(&val, code + *ip, sizeof(val));
    *ip += (uint32_t)sizeof(int32_t);
    return val;
}

typedef struct {
    int   ret_ip;
    int   argc;
    int   locals;
    aint *args_ptr;   // Отрицательная индексация для аргументов: arg[i] = args_ptr[-i]
    aint *locals_ptr; // Отрицательная индексация для локалок: local[i] = locals_ptr[-i]
    aint *saved_sp;   // Указатель вершины стека до вызова функции (для отката при RET/END)
    int   is_closure; // Если 1 - вызов через CALLC, замыкание лежит в args_ptr[1]
} call_frame;

static call_frame call_stack[CALL_STACK_CAPACITY];

static inline aint frame_get_closure(const call_frame *frame) {
    return frame->is_closure ? frame->args_ptr[1] : BOX(0);
}

static inline aint *get_closure_elem_ptr(aint closure, int idx, uint32_t insn_offset) {
    if (UNBOXED(closure) || closure == 0) vm_error("Closure access on non-closure value at 0x%x", insn_offset);
    data *d = TO_DATA((void *)closure);
    if (TAG(d->data_header) != CLOSURE_TAG) vm_error("Invalid closure tag at 0x%x", insn_offset);

    int len = LEN(d->data_header);
    if (idx < 0 || idx + 1 >= len) vm_error("Closure variable index %d out of bounds at 0x%x", idx, insn_offset);

    return &((aint *)closure)[1 + idx];
}

static inline aint get_closure_elem(aint closure, int idx, uint32_t insn_offset) {
    return *get_closure_elem_ptr(closure, idx, insn_offset);
}

// Инициализация нового кадра стека вызовов (общая функция для main, CALL и CALLC)
static inline void push_call_frame(int *csp, int ret_ip, int argc, aint *sp, int is_closure, uint32_t insn_offset) {
    if (*csp + 1 >= CALL_STACK_CAPACITY) {
        vm_error("Call stack overflow at 0x%x", insn_offset);
    }
    (*csp)++;
    call_stack[*csp].ret_ip     = ret_ip;
    call_stack[*csp].argc       = argc;
    call_stack[*csp].locals     = -1;
    call_stack[*csp].args_ptr   = sp + argc - 1;
    call_stack[*csp].locals_ptr = NULL;
    call_stack[*csp].saved_sp   = sp + argc + (is_closure ? 1 : 0);
    call_stack[*csp].is_closure = is_closure;
}

__attribute__((noinline))
static void eval(const bytefile *bf, uint32_t start_offset, aint *gc_operand_stack) {

    // Очищаем память стека после работы верификатора
    memset(gc_operand_stack, 0, OPERAND_STACK_CAPACITY * sizeof(aint));

    if (bf->global_area_size + 1024u >= (uint32_t)OPERAND_STACK_CAPACITY) {
        vm_error("Too many global variables (%u)", bf->global_area_size);
    }

    __gc_stack_bottom = (size_t)(gc_operand_stack + OPERAND_STACK_CAPACITY);

    // Глобальные переменные располагаются в самом низу стека операндов
    aint *globals_base = (aint *)__gc_stack_bottom - bf->global_area_size;
    for (uint32_t i = 0; i < bf->global_area_size; ++i) {
        globals_base[i] = BOX(0);
    }

    aint *sp_limit = gc_operand_stack + 32;

    // Держим стек прямо в __gc_stack_top с учетом интервала [top, bottom)
    #define SP (((aint *)__gc_stack_top) + 1)
    #define SET_SP(new_sp) (__gc_stack_top = (size_t)((aint *)(new_sp) - 1))

    SET_SP(globals_base);

    // Исчерпание стека проверено верификатором, а переполнение проверяем один раз в [c]begin
    #define CHECK_PUSH(n) do { if (SP - sp_limit < (ptrdiff_t)(n)) vm_error("Operand stack overflow at 0x%x", insn_offset); } while(0)

    // Вычисляем v до сдвига SP, чтобы PUSH(POP()) не ломал стек
    #define PUSH(v) do { \
        aint _val_to_push = (aint)(v); \
        SET_SP(SP - 1); \
        *SP = _val_to_push; \
    } while(0)

    #define POP() ({ \
        aint _v = *SP; \
        SET_SP(SP + 1); \
        _v; \
    })

    #define PEEK() (*SP)

    // Фейковые аргументы для точки входа main
    const int main_argc = 2;
    uint32_t insn_offset = start_offset;
    for (int i = 0; i < main_argc; ++i) {
        PUSH(BOX(0));
    }

    int csp = -1;
    push_call_frame(&csp, -1, main_argc, SP, 0, start_offset);

    const uint8_t *code = bf->code_ptr;
    const char *str = bf->string_ptr;
    uint32_t ip = start_offset;

    while (1) {
        insn_offset = ip;
        uint8_t op = read_byte_fast(code, &ip);
        uint8_t h  = (op & 0xF0u) >> 4;
        uint8_t l  = op & 0x0Fu;

        if (op == OP_STOP) break;

        if (h == H_BINOP) {
            aint y = POP();
            aint x = POP();

            if (l == BINOP_EQ) {
                if (UNBOXED(x) && UNBOXED(y)) PUSH(BOX(UNBOX(x) == UNBOX(y)));
                else if (UNBOXED(x) || UNBOXED(y)) PUSH(BOX(0));
                else vm_error("Invalid operands for '==' at 0x%x: comparing two boxed values", insn_offset);
                continue;
            }

            if (!UNBOXED(x) || !UNBOXED(y)) {
                vm_error("Binary operator %d expects integer operands at 0x%x", l, insn_offset);
            }

            aint vx = UNBOX(x);
            aint vy = UNBOX(y);
            aint res = 0;

            switch (l) {
                case BINOP_ADD: res = vx + vy; break;
                case BINOP_SUB: res = vx - vy; break;
                case BINOP_MUL: res = vx * vy; break;
                case BINOP_DIV:
                    if (vy == 0) vm_error("Division by zero at 0x%x", insn_offset);
                    res = vx / vy;
                    break;
                case BINOP_MOD:
                    if (vy == 0) vm_error("Modulo by zero at 0x%x", insn_offset);
                    res = vx % vy;
                    break;
                case BINOP_LT:  res = vx <  vy; break;
                case BINOP_LE:  res = vx <= vy; break;
                case BINOP_GT:  res = vx >  vy; break;
                case BINOP_GE:  res = vx >= vy; break;
                case BINOP_NE:  res = vx != vy; break;
                case BINOP_AND: res = vx && vy; break;
                case BINOP_OR:  res = vx || vy; break;
                default: break;
            }
            PUSH(BOX(res));
            continue;
        }

        if (h == H_LD || h == H_LDA || h == H_ST) {
            int idx = read_int32_fast(code, &ip);
            call_frame *frame = &call_stack[csp];
            aint *slot_ptr = NULL;

            switch (l) {
                case VAR_GLOBAL:  slot_ptr = &globals_base[idx]; break;
                case VAR_LOCAL:   slot_ptr = &frame->locals_ptr[-idx]; break;
                case VAR_ARG:     slot_ptr = &frame->args_ptr[-idx]; break;
                case VAR_CLOSURE: slot_ptr = get_closure_elem_ptr(frame_get_closure(frame), idx, insn_offset); break;
                default: break;
            }

            if (h == H_LD) PUSH(*slot_ptr);
            else if (h == H_LDA) PUSH((aint)slot_ptr);
            else *slot_ptr = PEEK(); // H_ST

            continue;
        }

        if (h == H_PATT) {
            aint x, y;
            switch (l) {
                case PATT_STRCMP:  y = POP(); x = POP(); PUSH(Bstring_patt((void *)x, (void *)y)); break;
                case PATT_STRING:  x = POP(); PUSH(Bstring_tag_patt((void *)x)); break;
                case PATT_ARRAY:   x = POP(); PUSH(Barray_tag_patt((void *)x)); break;
                case PATT_SEXP:    x = POP(); PUSH(Bsexp_tag_patt((void *)x)); break;
                case PATT_BOXED:   x = POP(); PUSH(Bboxed_patt((void *)x)); break;
                case PATT_UNBOXED: x = POP(); PUSH(Bunboxed_patt((void *)x)); break;
                case PATT_CLOSURE: x = POP(); PUSH(Bclosure_tag_patt((void *)x)); break;
                default: break;
            }
            continue;
        }

        switch (op) {
            case OP_CONST: {
                PUSH(BOX(read_int32_fast(code, &ip)));
                break;
            }
            case OP_STRING: {
                const char *s = &str[read_int32_fast(code, &ip)];
                aint arg = (aint)s;
                PUSH((aint)Bstring(&arg));
                break;
            }
            case OP_SEXP: {
                int tag_offset = read_int32_fast(code, &ip);
                int n = read_int32_fast(code, &ip);
                const char *tag_str = &str[tag_offset];

                for (int i = 0; i < n / 2; ++i) {
                    aint tmp = SP[i];
                    SP[i] = SP[n - 1 - i];
                    SP[n - 1 - i] = tmp;
                }

                SET_SP(SP - 1); // Место под тег
                for (int i = 0; i < n; ++i) SP[i] = SP[i + 1];
                SP[n] = LtagHash((char *)tag_str);

                void *res = Bsexp(SP, BOX(n + 1));
                SET_SP(SP + n + 1);
                PUSH((aint)res);
                break;
            }
            case OP_STI: {
                aint val = POP();
                aint ref = POP();
                if (UNBOXED(ref) || ref == 0) vm_error("Invalid reference in STI at 0x%x", insn_offset);
                *(aint *)ref = val;
                PUSH(val);
                break;
            }
            case OP_STA: {
                aint val = POP();
                aint idx = POP();
                if (UNBOXED(idx)) {
                    aint obj = POP();
                    PUSH((aint)Bsta((void *)obj, idx, (void *)val));
                } else {
                    if (idx == 0) vm_error("Null reference in STA at 0x%x", insn_offset);
                    PUSH((aint)Bsta(NULL, idx, (void *)val));
                }
                break;
            }
            case OP_JMP: {
                ip = (uint32_t)read_int32_fast(code, &ip);
                break;
            }
            case OP_END:
            case OP_RET: {
                aint ret_val = POP();
                call_frame *frame = &call_stack[csp];
                SET_SP(frame->saved_sp);
                if (frame->ret_ip == -1) return; // Возврат из main

                ip = (uint32_t)frame->ret_ip;
                csp--;
                PUSH(ret_val);
                break;
            }
            case OP_DROP: {
                (void)POP();
                break;
            }
            case OP_DUP: {
                PUSH(PEEK());
                break;
            }
            case OP_SWAP: {
                aint v1 = POP();
                aint v2 = POP();
                PUSH(v1);
                PUSH(v2);
                break;
            }
            case OP_ELEM: {
                aint idx = POP();
                aint obj = POP();
                PUSH((aint)Belem((void *)obj, idx));
                break;
            }
            case OP_CJMPZ: {
                uint32_t target = (uint32_t)read_int32_fast(code, &ip);
                if (UNBOX(POP()) == 0) ip = target;
                break;
            }
            case OP_CJMPNZ: {
                uint32_t target = (uint32_t)read_int32_fast(code, &ip);
                if (UNBOX(POP()) != 0) ip = target;
                break;
            }
            case OP_BEGIN:
            case OP_CBEGIN: {
                int nargs = read_int32_fast(code, &ip);
                uint32_t raw_param = (uint32_t)read_int32_fast(code, &ip);

                // В младшем полуслове лежит число локалок, в старшем - нужная глубина стека
                int nlocals = (int)(raw_param & 0xFFFFu);
                int req_stack = (int)((raw_param >> 16) & 0xFFFFu);

                call_frame *frame = &call_stack[csp];
                if (frame->argc != nargs) vm_error("Arity mismatch: expected %d, got %d", nargs, frame->argc);

                CHECK_PUSH(nlocals + req_stack);

                frame->locals = nlocals;
                frame->locals_ptr = SP - 1;

                if (nlocals > 0) {
                    SET_SP(SP - nlocals);
                    for (int i = 0; i < nlocals; ++i) {
                        SP[i] = BOX(0);
                    }
                }
                break;
            }
            case OP_CLOSURE: {
                int target = read_int32_fast(code, &ip);
                int n = read_int32_fast(code, &ip);

                call_frame *frame = &call_stack[csp];
                aint cur_closure = frame_get_closure(frame);

                SET_SP(SP - (n + 1));
                SP[0] = BOX(target);

                for (int i = 0; i < n; ++i) {
                    uint8_t dtype = read_byte_fast(code, &ip);
                    int idx = read_int32_fast(code, &ip);
                    aint val = BOX(0);
                    switch (dtype) {
                        case VAR_GLOBAL:  val = globals_base[idx]; break;
                        case VAR_LOCAL:   val = frame->locals_ptr[-idx]; break;
                        case VAR_ARG:     val = frame->args_ptr[-idx]; break;
                        case VAR_CLOSURE: val = get_closure_elem(cur_closure, idx, insn_offset); break;
                        default: break;
                    }
                    SP[i + 1] = val;
                }

                void *res = Bclosure(SP, BOX(n));
                SET_SP(SP + n + 1);
                PUSH((aint)res);
                break;
            }
            case OP_CALLC: {
                int argc = read_int32_fast(code, &ip);
                aint closure = SP[argc];
                if (UNBOXED(closure) || closure == 0) vm_error("CALLC on non-closure at 0x%x", insn_offset);
                if (TAG(TO_DATA((void *)closure)->data_header) != CLOSURE_TAG) vm_error("Not a closure at 0x%x", insn_offset);

                uint32_t target = (uint32_t)UNBOX(((aint *)closure)[0]);
                push_call_frame(&csp, (int)ip, argc, SP, 1, insn_offset);
                ip = target;
                break;
            }
            case OP_CALL: {
                uint32_t target = (uint32_t)read_int32_fast(code, &ip);
                int argc = read_int32_fast(code, &ip);
                push_call_frame(&csp, (int)ip, argc, SP, 0, insn_offset);
                ip = target;
                break;
            }
            case OP_TAG: {
                int tag_offset = read_int32_fast(code, &ip);
                int n = read_int32_fast(code, &ip);
                const char *tag_str = &str[tag_offset];
                aint val = POP();
                PUSH(Btag((void *)val, LtagHash((char *)tag_str), BOX(n)));
                break;
            }
            case OP_ARRAY: {
                int n = read_int32_fast(code, &ip);
                aint val = POP();
                PUSH(Barray_patt((void *)val, BOX(n)));
                break;
            }
            case OP_FAIL: {
                int line = read_int32_fast(code, &ip);
                int col = read_int32_fast(code, &ip);
                Bmatch_failure((void *)POP(), (char *)bf->filename, BOX(line), BOX(col));
                exit(EXIT_FAILURE);
            }
            case OP_LINE: {
                (void)read_int32_fast(code, &ip); // Пропускаем номер строки
                break;
            }
            case OP_CALL_READ: {
                PUSH(Lread());
                break;
            }
            case OP_CALL_WRITE: {
                aint v = POP();
                if (!UNBOXED(v)) vm_error("write expects integer at 0x%x", insn_offset);
                PUSH(Lwrite(v));
                break;
            }
            case OP_CALL_LENGTH: {
                aint v = POP();
                PUSH(Llength((void *)v));
                break;
            }
            case OP_CALL_STRING: {
                void *res = Lstring(SP);
                SP[0] = (aint)res;
                break;
            }
            case OP_CALL_ARRAY: {
                int n = read_int32_fast(code, &ip);
                for (int i = 0; i < n / 2; ++i) {
                    aint tmp = SP[i];
                    SP[i] = SP[n - 1 - i];
                    SP[n - 1 - i] = tmp;
                }

                void *res = Barray(SP, BOX(n));
                SET_SP(SP + n);
                PUSH((aint)res);
                break;
            }
            default: break;
        }
    }
}

static double elapsed_ms(struct timespec start, struct timespec end) {
    return (double)(end.tv_sec - start.tv_sec) * 1000.0 +
           (double)(end.tv_nsec - start.tv_nsec) / 1e6;
}

int main(int argc, char *argv[]) {
    bool bench = false;
    const char *fname = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--bench") == 0 || strcmp(argv[i], "-t") == 0) {
            bench = true;
        } else {
            fname = argv[i];
        }
    }

    if (!fname) {
        fprintf(stderr, "Usage: %s [--bench] <file.bc>\n", argv[0]);
        return EXIT_FAILURE;
    }

    aint gc_operand_stack[OPERAND_STACK_CAPACITY];

    __gc_init();
    bytefile *bf = read_file(fname);

    struct timespec t0, t1, t2;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    uint32_t main_offset = verify_bytecode(
        bf,
        gc_operand_stack, sizeof(gc_operand_stack),
        call_stack, sizeof(call_stack)
    );
    clock_gettime(CLOCK_MONOTONIC, &t1);

    eval(bf, main_offset, gc_operand_stack);
    clock_gettime(CLOCK_MONOTONIC, &t2);

    if (bench) {
        fprintf(stderr, "verify: %.4f ms, exec: %.4f ms\n",
                elapsed_ms(t0, t1), elapsed_ms(t1, t2));
    }

    close_file(bf);
    return EXIT_SUCCESS;
}