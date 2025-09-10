#include "server_crypto.h"
#include <FS.h>
#include <SPIFFS.h>
#include <MD5Builder.h>
#include "mbedtls/aes.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/md.h"

WebServer server(80);

// AES key (16 bytes para AES-128)
static const unsigned char aes_key[16] = {
    '1','2','3','4','5','6','7','8',
    '9','0','A','B','C','D','E','F'
};

// ---- Handler raíz: sirve el index.html ----
void handleRoot() {
  File file = SPIFFS.open("/index.html", "r");
  if (!file) {
    server.send(500, "text/plain", "No se pudo abrir index.html");
    return;
  }
  server.streamFile(file, "text/html");
  file.close();
}

// ---- Handler MD5 ----
void handleMD5() {
  if (!server.hasArg("msg")) {
    server.send(400, "text/plain", "Falta argumento msg");
    return;
  }
  String msg = server.arg("msg");

  MD5Builder md5;
  md5.begin();
  md5.add(msg);
  md5.calculate();

  server.send(200, "text/plain", md5.toString());
}

// ---- Handler AES ----
void handleAES() {
  if (!server.hasArg("msg")) {
    server.send(400, "text/plain", "Falta argumento msg");
    return;
  }
  String msg = server.arg("msg");

  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  mbedtls_aes_setkey_enc(&aes, aes_key, 128);

  unsigned char iv[16] = {0};

  // Pad a múltiplo de 16
  size_t len = msg.length();
  size_t padded_len = ((len + 15) / 16) * 16;
  unsigned char input[128] = {0};
  unsigned char output[128] = {0};
  memcpy(input, msg.c_str(), len);

  mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT,
                        padded_len, iv, input, output);

  String hex = "";
  for (size_t i = 0; i < padded_len; i++) {
    char buf[3];
    sprintf(buf, "%02X", output[i]);
    hex += buf;
  }

  server.send(200, "text/plain", hex);

  mbedtls_aes_free(&aes);
}

// ---- Handler ECC ----
void handleECC() {
  if (!server.hasArg("msg")) {
    server.send(400, "text/plain", "Falta argumento msg");
    return;
  }

  String msg = server.arg("msg");

  mbedtls_entropy_context entropy;
  mbedtls_ctr_drbg_context ctr_drbg;
  mbedtls_ecdsa_context ctx;

  mbedtls_entropy_init(&entropy);
  mbedtls_ctr_drbg_init(&ctr_drbg);
  mbedtls_ecdsa_init(&ctx);

  const char* pers = "ecdsa";
  mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy,
                        (const unsigned char*)pers, strlen(pers));

  // Cargar curva NIST P-256
  mbedtls_ecp_group_load(&ctx.grp, MBEDTLS_ECP_DP_SECP256R1);

  // Generar clave privada
  mbedtls_ecdsa_genkey(&ctx, MBEDTLS_ECP_DP_SECP256R1,
                       mbedtls_ctr_drbg_random, &ctr_drbg);

  // Hash del mensaje con MD5
  MD5Builder md5;
  md5.begin();
  md5.add(msg);
  md5.calculate();
  unsigned char hash[16];
  md5.getBytes(hash);

  unsigned char sig[80];
  size_t sig_len;
  mbedtls_ecdsa_write_signature(&ctx, MBEDTLS_MD_MD5,
                                hash, sizeof(hash),
                                sig, &sig_len,
                                mbedtls_ctr_drbg_random, &ctr_drbg);

  String result = "ECC signature (hex): ";
  for (size_t i = 0; i < sig_len; i++) {
    char buf[3];
    sprintf(buf, "%02X", sig[i]);
    result += buf;
  }

  server.send(200, "text/plain", result);

  mbedtls_ecdsa_free(&ctx);
  mbedtls_ctr_drbg_free(&ctr_drbg);
  mbedtls_entropy_free(&entropy);
}

// ---- Iniciar servidor ----
void startServer() {
  if (!SPIFFS.begin(true)) {
    Serial.println("Error montando SPIFFS");
    return;
  }

  server.on("/", HTTP_GET, handleRoot);
  server.on("/md5", HTTP_POST, handleMD5);
  server.on("/aes", HTTP_POST, handleAES);
  server.on("/ecc", HTTP_POST, handleECC);

  server.begin();
  Serial.println("Servidor iniciado en puerto 80");
}

void handleClientRequests() {
  server.handleClient();
}
