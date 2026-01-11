#include "crypto_toolkit.h"

bool generateRsaKeyPair(std::string &publicKeyStr, std::string &privateKeyStr, int keySize)
{
    bool result = false;
    EVP_PKEY_CTX *ctx = nullptr;
    EVP_PKEY *pkey = nullptr;
    BIO *bioPublic = nullptr;
    BIO *bioPrivate = nullptr;

    try
    {
        // Create context for key generation
        ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
        if (!ctx)
        {
            throw std::runtime_error("EVP_PKEY_CTX_new_id failed");
        }

        // Initialize key generation
        if (EVP_PKEY_keygen_init(ctx) <= 0)
        {
            throw std::runtime_error("EVP_PKEY_keygen_init failed");
        }

        // Set key size
        if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, keySize) <= 0)
        {
            throw std::runtime_error("EVP_PKEY_CTX_set_rsa_keygen_bits failed");
        }

        // Generate key pair
        if (EVP_PKEY_keygen(ctx, &pkey) <= 0)
        {
            throw std::runtime_error("EVP_PKEY_keygen failed");
        }

        // Write keys to memory BIOs
        bioPublic = BIO_new(BIO_s_mem());
        bioPrivate = BIO_new(BIO_s_mem());

        if (!PEM_write_bio_PUBKEY(bioPublic, pkey))
        {
            throw std::runtime_error("PEM_write_bio_PUBKEY failed");
        }

        if (!PEM_write_bio_PrivateKey(bioPrivate, pkey, nullptr, nullptr, 0, nullptr, nullptr))
        {
            throw std::runtime_error("PEM_write_bio_PrivateKey failed");
        }

        // Extract keys into strings
        char *pubKeyChar = nullptr;
        long pubKeyLen = BIO_get_mem_data(bioPublic, &pubKeyChar);
        publicKeyStr.assign(pubKeyChar, pubKeyLen);

        char *privKeyChar = nullptr;
        long privKeyLen = BIO_get_mem_data(bioPrivate, &privKeyChar);
        privateKeyStr.assign(privKeyChar, privKeyLen);

        result = true;
    }
    catch (const std::exception &ex)
    {
        std::cerr << "Error generating RSA key pair: " << ex.what() << std::endl;
        result = false;
    }

    // Cleanup
    if (bioPublic)
        BIO_free_all(bioPublic);
    if (bioPrivate)
        BIO_free_all(bioPrivate);
    if (pkey)
        EVP_PKEY_free(pkey);
    if (ctx)
        EVP_PKEY_CTX_free(ctx);

    return result;
}

EVP_PKEY *loadPublicKey(const std::string &filePath)
{
    EVP_PKEY *pkey = nullptr;
    FILE *fp = fopen(filePath.c_str(), "rb");
    if (fp == nullptr)
    {
        std::cerr << "Error opening public key file: " << filePath << std::endl;
        return nullptr;
    }

    pkey = PEM_read_PUBKEY(fp, nullptr, nullptr, nullptr);
    fclose(fp);

    if (pkey == nullptr)
    {
        std::cerr << "Error reading public key from file: " << filePath << std::endl;
    }

    return pkey;
}

EVP_PKEY *loadPrivateKey(const std::string &filePath)
{
    EVP_PKEY *pkey = nullptr;
    FILE *fp = fopen(filePath.c_str(), "rb");
    if (fp == nullptr)
    {
        std::cerr << "Error opening private key file: " << filePath << std::endl;
        return nullptr;
    }

    pkey = PEM_read_PrivateKey(fp, nullptr, nullptr, nullptr);
    fclose(fp);

    if (pkey == nullptr)
    {
        std::cerr << "Error reading private key from file: " << filePath << std::endl;
    }

    return pkey;
}

bool SignData(const std::string &data, EVP_PKEY *privateKey, std::vector<unsigned char> &signature)
{
    bool result = false;
    EVP_MD_CTX *mdctx = nullptr;
    size_t sigLen = 0;

    try
    {
        mdctx = EVP_MD_CTX_new();
        if (!mdctx)
        {
            throw std::runtime_error("EVP_MD_CTX_new failed");
        }

        if (EVP_DigestSignInit(mdctx, nullptr, EVP_sha256(), nullptr, privateKey) <= 0)
        {
            throw std::runtime_error("EVP_DigestSignInit failed");
        }

        if (EVP_DigestSignUpdate(mdctx, data.c_str(), data.length()) <= 0)
        {
            throw std::runtime_error("EVP_DigestSignUpdate failed");
        }

        // Determine the buffer length
        if (EVP_DigestSignFinal(mdctx, nullptr, &sigLen) <= 0)
        {
            throw std::runtime_error("EVP_DigestSignFinal (get length) failed");
        }

        signature.resize(sigLen);

        if (EVP_DigestSignFinal(mdctx, signature.data(), &sigLen) <= 0)
        {
            throw std::runtime_error("EVP_DigestSignFinal failed");
        }

        // Resize the signature to the actual length
        signature.resize(sigLen);

        result = true;
    }
    catch (const std::exception &ex)
    {
        std::cerr << "Error signing data: " << ex.what() << std::endl;
        ERR_print_errors_fp(stderr);
        result = false;
    }

    if (mdctx)
        EVP_MD_CTX_free(mdctx);
    return result;
}

bool VerifySignature(const std::string &data, EVP_PKEY *publicKey, const std::vector<unsigned char> &signature)
{
    EVP_MD_CTX *mdctx = nullptr;
    bool result = false;

    try
    {
        mdctx = EVP_MD_CTX_new();
        if (!mdctx)
        {
            throw std::runtime_error("EVP_MD_CTX_new failed");
        }

        if (EVP_DigestVerifyInit(mdctx, nullptr, EVP_sha256(), nullptr, publicKey) <= 0)
        {
            throw std::runtime_error("EVP_DigestVerifyInit failed");
        }

        if (EVP_DigestVerifyUpdate(mdctx, data.c_str(), data.length()) <= 0)
        {
            throw std::runtime_error("EVP_DigestVerifyUpdate failed");
        }

        int rc = EVP_DigestVerifyFinal(mdctx, signature.data(), signature.size());
        if (rc == 1)
        {
            // Signature is valid
            result = true;
        }
        else if (rc == 0)
        {
            // Signature is invalid
            std::cerr << "Signature verification failed: Invalid signature" << std::endl;
            result = false;
        }
        else
        {
            // Error occurred
            throw std::runtime_error("EVP_DigestVerifyFinal failed");
        }
    }
    catch (const std::exception &ex)
    {
        std::cerr << "Error verifying signature: " << ex.what() << std::endl;
        ERR_print_errors_fp(stderr);
        result = false;
    }

    if (mdctx)
        EVP_MD_CTX_free(mdctx);
    return result;
}

std::string Base64Encode(const std::vector<unsigned char> &binaryData)
{
    BIO *bio, *b64;
    BUF_MEM *bufferPtr;
    b64 = BIO_new(BIO_f_base64());
    bio = BIO_new(BIO_s_mem());
    bio = BIO_push(b64, bio);
    // Ignore newlines - write everything in one line
    BIO_set_flags(bio, BIO_FLAGS_BASE64_NO_NL);
    BIO_write(bio, binaryData.data(), binaryData.size());
    BIO_flush(bio);
    BIO_get_mem_ptr(bio, &bufferPtr);
    std::string encodedData(bufferPtr->data, bufferPtr->length);
    BIO_free_all(bio);
    return encodedData;
}

std::vector<unsigned char> Base64Decode(const std::string &base64Str)
{
    BIO *bio, *b64;
    int decodeLen = base64Str.length();
    std::vector<unsigned char> decodedData(decodeLen);
    b64 = BIO_new(BIO_f_base64());
    bio = BIO_new_mem_buf(base64Str.data(), base64Str.length());
    bio = BIO_push(b64, bio);
    // Ignore newlines - read everything in one line
    BIO_set_flags(bio, BIO_FLAGS_BASE64_NO_NL);
    int length = BIO_read(bio, decodedData.data(), decodeLen);
    decodedData.resize(length);
    BIO_free_all(bio);
    return decodedData;
}

std::string sha256(const std::string &inputStr)
{
    unsigned char hash[SHA256_DIGEST_LENGTH];

    // Compute SHA-256 hash of the input string
    if (!SHA256(reinterpret_cast<const unsigned char *>(inputStr.c_str()), inputStr.size(), hash))
    {
        throw std::runtime_error("SHA256 calculation failed");
    }

    // Convert the hash to a hexadecimal string
    std::stringstream ss;
    ss << std::hex << std::setfill('0');
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++)
    {
        ss << std::setw(2) << static_cast<int>(hash[i]);
    }

    return ss.str();
}

bool getRaspberryPiSerial(std::string &serial)
{
    FILE *fp = fopen("/proc/cpuinfo", "r");
    if (fp == nullptr)
    {
        std::cerr << "Error opening /proc/cpuinfo" << std::endl;
        return false;
    }

    char line[256];
    bool found = false;
    while (fgets(line, sizeof(line), fp))
    {
        // Check if the line starts with "Serial"
        if (strncmp(line, "Serial", 6) == 0)
        {
            char *colon = strchr(line, ':');
            if (colon)
            {
                // Move past the colon and any leading whitespace
                char *serialStart = colon + 1;
                while (*serialStart == ' ' || *serialStart == '\t')
                    serialStart++;

                // Remove any trailing whitespace or newline characters
                char *end = serialStart + strlen(serialStart) - 1;
                while (end > serialStart && (*end == '\n' || *end == '\r' || *end == ' ' || *end == '\t'))
                {
                    *end = '\0';
                    end--;
                }

                serial.assign(serialStart);
                found = true;
                break;
            }
        }
    }

    fclose(fp);

    if (!found)
    {
        std::cerr << "Serial number not found in /proc/cpuinfo" << std::endl;
        return false;
    }

    return true;
}
