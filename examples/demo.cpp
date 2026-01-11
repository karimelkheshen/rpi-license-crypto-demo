#include <iostream>
#include <fstream>
#include <vector>
#include <cstdlib>

#include "crypto_toolkit.h"

int main()
{
    // 1. Generate RSA Key Pair
    std::string publicKeyStr, privateKeyStr;
    int keySize = 2048;

    std::cout << "Generating RSA Key Pair (" << keySize << " bits)..." << std::endl;
    bool genSuccess = generateRsaKeyPair(publicKeyStr, privateKeyStr, keySize);
    if (!genSuccess)
    {
        std::cerr << "Failed to generate RSA key pair." << std::endl;
        return 1;
    }
    std::cout << "RSA Key Pair Generation: SUCCESS" << std::endl;

    // 2. Save Keys to Temporary Files
    const std::string pubKeyPath = "temp_public.pem";
    const std::string privKeyPath = "temp_private.pem";

    std::ofstream pubFile(pubKeyPath, std::ios::out | std::ios::binary);
    std::ofstream privFile(privKeyPath, std::ios::out | std::ios::binary);

    if (!pubFile || !privFile)
    {
        std::cerr << "Failed to create temporary key files." << std::endl;
        return 1;
    }

    pubFile.write(publicKeyStr.c_str(), publicKeyStr.size());
    privFile.write(privateKeyStr.c_str(), privateKeyStr.size());

    pubFile.close();
    privFile.close();

    std::cout << "Temporary Key Files Created: " << pubKeyPath << ", " << privKeyPath << std::endl;

    // 3. Load Public and Private Keys from Files
    EVP_PKEY *publicKey = loadPublicKey(pubKeyPath);
    if (!publicKey)
    {
        std::cerr << "Failed to load public key." << std::endl;
        // Cleanup temporary files
        std::remove(pubKeyPath.c_str());
        std::remove(privKeyPath.c_str());
        return 1;
    }
    std::cout << "Public Key Loaded Successfully." << std::endl;

    EVP_PKEY *privateKey = loadPrivateKey(privKeyPath);
    if (!privateKey)
    {
        std::cerr << "Failed to load private key." << std::endl;
        EVP_PKEY_free(publicKey);
        // Cleanup temporary files
        std::remove(pubKeyPath.c_str());
        std::remove(privKeyPath.c_str());
        return 1;
    }
    std::cout << "Private Key Loaded Successfully." << std::endl;

    // 4. Sign Data
    std::string dataToSign = "This is a test message for signing.";
    std::vector<unsigned char> signature;

    std::cout << "Signing Data: \"" << dataToSign << "\"" << std::endl;
    bool signSuccess = SignData(dataToSign, privateKey, signature);
    if (!signSuccess)
    {
        std::cerr << "Data Signing: FAILURE" << std::endl;
        EVP_PKEY_free(publicKey);
        EVP_PKEY_free(privateKey);
        // Cleanup temporary files
        std::remove(pubKeyPath.c_str());
        std::remove(privKeyPath.c_str());
        return 1;
    }
    std::cout << "Data Signing: SUCCESS" << std::endl;

    // 5. Verify Signature
    std::cout << "Verifying Signature..." << std::endl;
    bool verifySuccess = VerifySignature(dataToSign, publicKey, signature);
    if (verifySuccess)
    {
        std::cout << "Signature Verification: SUCCESS" << std::endl;
    }
    else
    {
        std::cout << "Signature Verification: FAILURE" << std::endl;
    }

    // 6. Base64 Encode and Decode the Signature
    std::cout << "Encoding Signature to Base64..." << std::endl;
    std::string encodedSignature = Base64Encode(signature);
    std::cout << "Base64 Encoded Signature: " << encodedSignature << std::endl;

    std::cout << "Decoding Signature from Base64..." << std::endl;
    std::vector<unsigned char> decodedSignature = Base64Decode(encodedSignature);
    std::cout << "Decoded Signature Length: " << decodedSignature.size() << " bytes" << std::endl;

    // Verify that decoded signature matches the original
    bool decodeMatch = (signature == decodedSignature);
    std::cout << "Base64 Encode/Decode Match: " << (decodeMatch ? "YES" : "NO") << std::endl;

    // 7. Generate SHA-256 Hash
    std::string inputString = "test string";
    std::cout << "Generating SHA-256 Hash for: \"" << inputString << "\"" << std::endl;
    try
    {
        std::string hash = sha256(inputString);
        std::cout << "SHA-256 Hash: " << hash << std::endl;
    }
    catch (const std::exception &ex)
    {
        std::cerr << "SHA-256 Generation Failed: " << ex.what() << std::endl;
    }

    // 8. Retrieve Raspberry Pi Serial Number
    std::cout << "Retrieving Raspberry Pi Serial Number..." << std::endl;
    std::string serialNumber;
    bool serialSuccess = getRaspberryPiSerial(serialNumber);
    if (serialSuccess)
    {
        std::cout << "Raspberry Pi Serial Number: " << serialNumber << std::endl;
    }
    else
    {
        std::cout << "Failed to retrieve Raspberry Pi serial number." << std::endl;
    }

    // Cleanup: Free loaded keys and remove temporary files
    EVP_PKEY_free(publicKey);
    EVP_PKEY_free(privateKey);
    std::remove(pubKeyPath.c_str());
    std::remove(privKeyPath.c_str());

    return (genSuccess && verifySuccess && decodeMatch) ? 0 : 1;
}