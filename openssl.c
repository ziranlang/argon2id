#include "derive_job.h"
#include <openssl/core_names.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#ifdef __EMSCRIPTEN__
#include <emscripten.h>
#else
#define EMSCRIPTEN_KEEPALIVE static
#endif

EMSCRIPTEN_KEEPALIVE int zx_argon2id_compute(const uint8_t *password,
                                             size_t password_size, const uint8_t *salt,
                                             size_t salt_size, const uint32_t *options,
                                             uint8_t *output) {
  uint32_t memory = options[0], passes = options[1], lanes = options[2];
  uint32_t version = 0x13, threads = 1, clean = 1;
  OSSL_PARAM params[] = {
      OSSL_PARAM_octet_string(OSSL_KDF_PARAM_PASSWORD, (void *)password, password_size),
      OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, salt_size),
      OSSL_PARAM_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memory),
      OSSL_PARAM_uint32(OSSL_KDF_PARAM_ITER, &passes),
      OSSL_PARAM_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
      OSSL_PARAM_uint32(OSSL_KDF_PARAM_THREADS, &threads),
      OSSL_PARAM_uint32(OSSL_KDF_PARAM_ARGON2_VERSION, &version),
      OSSL_PARAM_uint32(OSSL_KDF_PARAM_EARLY_CLEAN, &clean),
      OSSL_PARAM_END};
  EVP_KDF *algorithm = EVP_KDF_fetch(NULL, "ARGON2ID", NULL);
  EVP_KDF_CTX *context = algorithm ? EVP_KDF_CTX_new(algorithm) : NULL;
  int ok = context && EVP_KDF_derive(context, output, options[3], params) == 1;
  EVP_KDF_CTX_free(context);
  EVP_KDF_free(algorithm);
  return ok;
}

static int decode(ZxRuntime *r, ZxValue value, ZxDeriveParameters *parameters) {
  if (value.type != ZX_OBJECT) {
    return 0;
  }
  ZxValue memory = zx_get(r, value, zx_utf8(r, "memoryKiB"));
  ZxValue passes = zx_get(r, value, zx_utf8(r, "passes"));
  ZxValue lanes = zx_get(r, value, zx_utf8(r, "lanes"));
  ZxValue length = zx_get(r, value, zx_utf8(r, "length"));
  if (!zx_derive_integer(lanes, 1, 4) ||
      !zx_derive_integer(memory, lanes.number * 8, 65536) ||
      !zx_derive_integer(passes, 1, 10) || memory.number * passes.number > 196608 ||
      !zx_derive_integer(length, 16, 64)) {
    return 0;
  }
  parameters->options[0] = (uint32_t)memory.number;
  parameters->options[1] = (uint32_t)passes.number;
  parameters->options[2] = (uint32_t)lanes.number;
  parameters->options[3] = (uint32_t)length.number;
  parameters->output_size = parameters->options[3];
  return 1;
}

static int configuration(ZxRuntime *r, const ZxValue *args, size_t count,
                         ZxDeriveParameters *parameters) {
  return count && decode(r, args[0], parameters);
}

static ZxValue create(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t count) {
  (void)self;
  (void)args;
  (void)count;
  static const ZxDeriveMethod method = {
      "_zx_argon2id_compute", 1024, 8, 64, configuration, zx_argon2id_compute};
  return zx_derive_methods(r, &method);
}

void zx_argon2id_register(ZxRuntime *r, void *platform) {
  (void)platform;
  zx_register_native(r, "argon2id.create", create);
}
