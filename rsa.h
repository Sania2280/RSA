#ifndef RSA_H
#define RSA_H

#include "openssl/bn.h"
#include <QString>

static constexpr char alphabet[] = {
    '\0',  // 0  NULL
    '\x01', '\x02', '\x03', '\x04', '\x05', '\x06', '\x07', // 1-7
    '\b', '\t', '\n', '\v', '\f', '\r',                     // 8-13
    '\x0E', '\x0F', '\x10', '\x11', '\x12', '\x13',         // 14-19
    '\x14', '\x15', '\x16', '\x17', '\x18', '\x19',         // 20-25
    '\x1A', '\x1B', '\x1C', '\x1D', '\x1E', '\x1F',         // 26-31
    ' ',  '!',  '"',  '#',  '$',  '%',  '&',  '\'',         // 32-39
    '(',  ')',  '*',  '+',  ',',  '-',  '.',  '/',          // 40-47
    '0',  '1',  '2',  '3',  '4',  '5',  '6',  '7',          // 48-55
    '8',  '9',  ':',  ';',  '<',  '=',  '>',  '?',          // 56-63
    '@',  'A',  'B',  'C',  'D',  'E',  'F',  'G',          // 64-71
    'H',  'I',  'J',  'K',  'L',  'M',  'N',  'O',          // 72-79
    'P',  'Q',  'R',  'S',  'T',  'U',  'V',  'W',          // 80-87
    'X',  'Y',  'Z',  '[',  '\\', ']',  '^',  '_',          // 88-95
    '`',  'a',  'b',  'c',  'd',  'e',  'f',  'g',          // 96-103
    'h',  'i',  'j',  'k',  'l',  'm',  'n',  'o',          // 104-111
    'p',  'q',  'r',  's',  't',  'u',  'v',  'w',          // 112-119
    'x',  'y',  'z',  '{',  '|',  '}',  '~'                 // 120-126
};

static constexpr int alphabetSize = 127;

class RSSA
{
public:
    RSSA();

    char *Crypt(QString text, BIGNUM *&closeKey, BIGNUM *&n);
    QString DeCrypt(QString text, BIGNUM* &closeKey, BIGNUM* &n);
};

#endif // RSA_H
