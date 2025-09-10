#include <MD5Builder.h>
#include "mbedtls/aes.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/md.h"
#include <Arduino.h>

// ====================== MD5 ======================
void ejemploMD5() {
  Serial.println("\n=== EJEMPLO MD5 ===");
  String mensaje = "hello world";
  MD5Builder md5;
  md5.begin();
  md5.add(mensaje);
  md5.calculate();
  String hash = md5.toString();

  Serial.print("Texto: ");
  Serial.println(mensaje);
  Serial.print("MD5: ");
  Serial.println(hash);
}


void ejemploAES() {
  Serial.println("\n=== EJEMPLO AES ===");

  unsigned char key[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
  unsigned char input[16] = "012345678901234";  // 16 bytes
  unsigned char output[16];
  unsigned char decrypted[16];

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);

  // Encriptar
  mbedtls_aes_setkey_enc(&aes, key, 128);
  mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, input, output);

  Serial.print("Encrypted: ");
  for (int i = 0; i < 16; i++) {
    Serial.printf("%02X", output[i]);
  }
  Serial.println();

  // Desencriptar
  mbedtls_aes_setkey_dec(&aes, key, 128);
  mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_DECRYPT, output, decrypted);

  Serial.print("Decrypted: ");
  for (int i = 0; i < 16; i++) {
    Serial.print((char)decrypted[i]);
  }
  Serial.println();

  mbedtls_aes_free(&aes);
}


void ejemploECC() {
  Serial.println("\n=== EJEMPLO FIRMA DIGITAL ECC ===");

  mbedtls_ecdsa_context ctx_sign, ctx_verify;
  mbedtls_ctr_drbg_context ctr_drbg;
  mbedtls_entropy_context entropy;

  const char *pers = "ecdsa_demo";
  mbedtls_ecdsa_init(&ctx_sign);
  mbedtls_ecdsa_init(&ctx_verify);
  mbedtls_ctr_drbg_init(&ctr_drbg);
  mbedtls_entropy_init(&entropy);

  // Inicializar RNG
  mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy,
                        (const unsigned char *)pers, strlen(pers));

  // Generar clave en curva secp256r1
  mbedtls_ecdsa_genkey(&ctx_sign, MBEDTLS_ECP_DP_SECP256R1,
                       mbedtls_ctr_drbg_random, &ctr_drbg);

  // Copiar clave pública al verificador
  mbedtls_ecp_group_copy(&ctx_verify.grp, &ctx_sign.grp);
  mbedtls_ecp_copy(&ctx_verify.Q, &ctx_sign.Q);

  // Mensaje a firmar
  const char msg[] = "Hola ESP32 con ECC";
  unsigned char hash[32];
  mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
             (const unsigned char *)msg, strlen(msg), hash);

  // Firmar
  unsigned char sig[64];
  size_t sig_len;
  mbedtls_ecdsa_write_signature(&ctx_sign, MBEDTLS_MD_SHA256,
                                hash, sizeof(hash),
                                sig, &sig_len,
                                mbedtls_ctr_drbg_random, &ctr_drbg);

  Serial.print("Firma generada (len=");
  Serial.print(sig_len);
  Serial.println("):");
  for (size_t i = 0; i < sig_len; i++) {
    Serial.printf("%02X", sig[i]);
  }
  Serial.println();

  // Verificar
  int ret = mbedtls_ecdsa_read_signature(&ctx_verify,
                                         hash, sizeof(hash),
                                         sig, sig_len);

  if (ret == 0)
    Serial.println("Firma verificada correctamente ✅");
  else
    Serial.println("Error en verificación ❌");

  // Liberar
  mbedtls_ecdsa_free(&ctx_sign);
  mbedtls_ecdsa_free(&ctx_verify);
  mbedtls_ctr_drbg_free(&ctr_drbg);
  mbedtls_entropy_free(&entropy);
}

// ====================== SETUP ======================
void setup() {
  Serial.begin(115200);
  delay(2000);

  ejemploMD5();
  ejemploAES();
  ejemploECC();
}

void loop() {
  // No se repite nada
}
