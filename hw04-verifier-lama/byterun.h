#ifndef BYTERUN_H
#define BYTERUN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef struct {
    const char *filename;
    uint32_t stringtab_size;
    uint32_t global_area_size;
    uint32_t public_symbols_number;
    const char *public_ptr;
    const char *string_ptr;
    uint8_t *code_ptr; // без const, т.к. верификатор дописывает глубину стека в [c]begin
    uint32_t code_size;
    char *raw_data;
} bytefile;

// Группы инструкций по старшему полубайту (high nibble)
typedef enum {
    H_BINOP = 0x0,
    H_LD    = 0x2,
    H_LDA   = 0x3,
    H_ST    = 0x4,
    H_PATT  = 0x6
} insn_group_t;

// Коды бинарных операций (low nibble при H_BINOP)
typedef enum {
    BINOP_ADD = 1,
    BINOP_SUB = 2,
    BINOP_MUL = 3,
    BINOP_DIV = 4,
    BINOP_MOD = 5,
    BINOP_LT  = 6,
    BINOP_LE  = 7,
    BINOP_GT  = 8,
    BINOP_GE  = 9,
    BINOP_EQ  = 10,
    BINOP_NE  = 11,
    BINOP_AND = 12,
    BINOP_OR  = 13
} binop_code_t;

// Локация переменной (low nibble для LD/LDA/ST и байт спецификатора в CLOSURE)
typedef enum {
    VAR_GLOBAL  = 0,
    VAR_LOCAL   = 1,
    VAR_ARG     = 2,
    VAR_CLOSURE = 3
} var_loc_t;

// Виды сопоставления с образцом (low nibble при H_PATT)
typedef enum {
    PATT_STRCMP  = 0,
    PATT_STRING  = 1,
    PATT_ARRAY   = 2,
    PATT_SEXP    = 3,
    PATT_BOXED   = 4,
    PATT_UNBOXED = 5,
    PATT_CLOSURE = 6
} patt_code_t;

// Полные опкоды инструкций
typedef enum {
    OP_CONST      = 0x10,
    OP_STRING     = 0x11,
    OP_SEXP       = 0x12,
    OP_STI        = 0x13,
    OP_STA        = 0x14,
    OP_JMP        = 0x15,
    OP_END        = 0x16,
    OP_RET        = 0x17,
    OP_DROP       = 0x18,
    OP_DUP        = 0x19,
    OP_SWAP       = 0x1A,
    OP_ELEM       = 0x1B,

    OP_CJMPZ      = 0x50,
    OP_CJMPNZ     = 0x51,
    OP_BEGIN      = 0x52,
    OP_CBEGIN     = 0x53,
    OP_CLOSURE    = 0x54,
    OP_CALLC      = 0x55,
    OP_CALL       = 0x56,
    OP_TAG        = 0x57,
    OP_ARRAY      = 0x58,
    OP_FAIL       = 0x59,
    OP_LINE       = 0x5A,

    OP_CALL_READ   = 0x70,
    OP_CALL_WRITE  = 0x71,
    OP_CALL_LENGTH = 0x72,
    OP_CALL_STRING = 0x73,
    OP_CALL_ARRAY  = 0x74,

    OP_STOP       = 0xFF
} opcode_t;

_Noreturn void vm_error(const char *fmt, ...);

#define OPERAND_STACK_CAPACITY (256 * 1024)
#define CALL_STACK_CAPACITY    (64 * 1024)
#define MAX_VERIFY_CODE_SIZE   (128 * 1024)

_Noreturn void vm_error(const char *fmt, ...);

bytefile *read_file(const char *fname);
void close_file(bytefile *bf);

uint32_t get_public_offset(const bytefile *bf, uint32_t i);
const char *get_public_name(const bytefile *bf, uint32_t i);
uint8_t get_public_flag(const bytefile *bf, uint32_t i);

uint32_t verify_bytecode(bytefile *bf, void *info_buf, size_t info_buf_size, void *worklist_buf, size_t worklist_buf_size);

#endif