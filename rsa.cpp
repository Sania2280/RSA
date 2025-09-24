#include "rsa.h"
#include <QDebug>

#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/rand.h>

#include <openssl/bn.h>

RSSA::RSSA() {}

char *RSSA::Crypt(QString text, BIGNUM *&closeKey, BIGNUM *&n)
{
    BN_CTX* ctx = BN_CTX_new();
    if (!ctx) return nullptr;

    BIGNUM *p = BN_new(), *q = BN_new();
    if (!p || !q) { BN_free(p); BN_free(q); BN_CTX_free(ctx); return nullptr; }

    if (!BN_generate_prime_ex(p, 512, 0, nullptr, nullptr, nullptr) ||
        !BN_generate_prime_ex(q, 512, 0, nullptr, nullptr, nullptr)) {
        BN_free(p); BN_free(q); BN_CTX_free(ctx); return nullptr;
    }

    // n = p * q
    BIGNUM* newN = BN_new();
    BN_mul(newN, p, q, ctx);
    if (n) BN_free(n);
    n = newN;

    // phi = (p-1)*(q-1)
    BIGNUM *one = BN_new(), *p1 = BN_new(), *q1 = BN_new(), *fi = BN_new();
    BN_one(one); BN_sub(p1, p, one); BN_sub(q1, q, one); BN_mul(fi, p1, q1, ctx);

    BIGNUM* e = BN_new();
    BN_set_word(e, RSA_F4);

    BIGNUM* newCloseKey = BN_mod_inverse(nullptr, e, fi, ctx);
    if (closeKey) BN_free(closeKey);
    closeKey = newCloseKey;

    // Шифрування
    QStringList encryptedParts;
    for (int i = 0; i < text.size(); ++i) {
        int idx = 0;
        for (int j = 0; j < alphabetSize; ++j) {
            if (text[i] == alphabet[j]) { idx = j; break; }
        }
        BIGNUM* mesINT = BN_new();
        BN_set_word(mesINT, idx);

        BIGNUM* c = BN_new();
        BN_mod_exp(c, mesINT, e, n, ctx);

        char* dec = BN_bn2dec(c);
        encryptedParts << dec;

        OPENSSL_free(dec);
        BN_free(mesINT); BN_free(c);
    }

    BN_free(p); BN_free(q); BN_free(one); BN_free(p1); BN_free(q1); BN_free(fi); BN_free(e);
    BN_CTX_free(ctx);

    QByteArray result = encryptedParts.join(" ").toUtf8();
    char* out = (char*)OPENSSL_malloc(result.size() + 1);
    memcpy(out, result.constData(), result.size());
    out[result.size()] = 0;

    return out;
}

QString RSSA::DeCrypt(QString text, BIGNUM* &closeKey, BIGNUM* &n)
{
    BN_CTX* ctx = BN_CTX_new();
    QStringList parts = QString(text).split(' ', Qt::SkipEmptyParts);
    QString decryptedText;

    for (const QString& part : parts) {
        BIGNUM* mesINT = nullptr;
        BN_dec2bn(&mesINT, part.toUtf8().constData());

        BIGNUM* res = BN_new();
        BN_mod_exp(res, mesINT, closeKey, n, ctx);

        int idx = BN_get_word(res);
        if (idx >= 0 && idx < alphabetSize)
            decryptedText += alphabet[idx];

        BN_free(mesINT); BN_free(res);
    }

    BN_CTX_free(ctx);
    return decryptedText;
}
