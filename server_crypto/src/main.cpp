#include <Arduino.h>
#include <WiFi.h>
#include "server_crypto.h"

const char* ap_ssid = "ESP32_CRYPTO_AP";
const char* ap_password = "12345678";

void setup() {
  Serial.begin(115200);
  delay(1000);

  // Iniciar como Access Point
  WiFi.mode(WIFI_AP);
  WiFi.softAP(ap_ssid, ap_password);

  Serial.println("ESP32 en modo Access Point!");
  Serial.print("SSID: ");
  Serial.println(ap_ssid);
  Serial.print("IP: ");
  Serial.println(WiFi.softAPIP());

  // Iniciar servidor
  startServer();
}

void loop() {
  handleClientRequests();
}
