#ifndef CRYPTO_TOOLKIT_H
#define CRYPTO_TOOLKIT_H

#include <openssl/evp.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <string>
#include <vector>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <sstream>

// Function to generate RSA key pair
bool generateRsaKeyPair(std::string &publicKeyStr, std::string &privateKeyStr, int keySize = 2048);

// Function to load public key from file
EVP_PKEY *loadPublicKey(const std::string &filePath);

// Function to load private key from file
EVP_PKEY *loadPrivateKey(const std::string &filePath);

// Function to sign data
bool SignData(const std::string &data, EVP_PKEY *privateKey, std::vector<unsigned char> &signature);

// Function to verify signature
bool VerifySignature(const std::string &data, EVP_PKEY *publicKey, const std::vector<unsigned char> &signature);

// Function to encode binary data (generated signature) into base64 string
std::string Base64Encode(const std::vector<unsigned char> &binaryData);

// Function to decode a base64 string (encoded signature) back to binary
std::vector<unsigned char> Base64Decode(const std::string &base64Str);

// Generate sha256 string of input string
std::string sha256(const std::string &inputStr);

// Get Raspberry Pi Serial Number
bool getRaspberryPiSerial(std::string &serial);

#endif // CRYPTO_TOOLKIT_H
