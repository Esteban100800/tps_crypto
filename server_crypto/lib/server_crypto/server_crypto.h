#pragma once
#include <WebServer.h>
#include "Arduino.h"
extern WebServer server;

void startServer();
void handleClientRequests();

// Handlers
void handleRoot();
void handleMD5();
void handleAES();
void handleECC();
