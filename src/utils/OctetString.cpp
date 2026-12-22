/*
 * Copyright (C) 2025 raposeidon
 * Licensed under the Apache License, Version 2.0 (the "License");
*/

// This file implements the OctetString class for handling byte strings,
// including conversion between hex strings, plain strings, and raw byte buffers.

#include "utils/OctetString.h"
#include <algorithm>
#include <stdexcept>
#include <cctype>

namespace eccsi_sakke::utils {

/**
 * @brief Secure memory wipe that resists compiler dead-store elimination.
 *
 * Writes through a volatile pointer, preventing the compiler from
 * optimizing away the zeroing of sensitive data.
 */
static void secureClear(void *ptr, size_t len)
{
    if (ptr && len > 0)
    {
        volatile unsigned char *p = static_cast<volatile unsigned char *>(ptr);
        for (size_t i = 0; i < len; ++i)
            p[i] = 0;
    }
}

/**
 * @brief Default constructor. Constructs an empty OctetString.
 */
OctetString::OctetString() = default;

/**
 * @brief Destructor. Securely wipes the internal data.
 */
OctetString::~OctetString()
{
    if (!data.empty())
        secureClear(data.data(), data.size());
}

/**
 * @brief Construct from a byte vector.
 * @param bytes The byte vector.
 */
OctetString::OctetString(const std::vector<uint8_t> &bytes)
    : data(bytes) {}

/**
 * @brief Move-construct from a byte vector.
 * @param bytes The byte vector (rvalue).
 */
OctetString::OctetString(std::vector<uint8_t> &&bytes) noexcept
    : data(std::move(bytes)) {}

/**
 * @brief Move constructor.
 * @param other The OctetString to move from.
 */
OctetString::OctetString(OctetString &&other) noexcept
    : data(std::move(other.data)) {}

/**
 * @brief Copy assignment. Securely wipes old data before overwriting.
 * @param other The OctetString to copy from.
 */
OctetString &OctetString::operator=(const OctetString &other)
{
    if (this != &other)
    {
        if (!data.empty())
            secureClear(data.data(), data.size());
        data = other.data;
    }
    return *this;
}

/**
 * @brief Move assignment. Securely wipes old data before overwriting.
 * @param other The OctetString to move from.
 */
OctetString &OctetString::operator=(OctetString &&other) noexcept
{
    if (this != &other)
    {
        if (!data.empty())
            secureClear(data.data(), data.size());
        data = std::move(other.data);
    }
    return *this;
}

/**
 * @brief Create an OctetString from a hex string.
 * @param hexStr The input hex string.
 * @throws std::invalid_argument if input is invalid hex.
 */
OctetString OctetString::fromHex(const std::string &hexStr)
{
    // erase whitespace (isspace: space, \n, \t, etc)
    std::string hex;
    hex.reserve(hexStr.size());
    for (char c : hexStr)
    {
        if (!isspace(static_cast<unsigned char>(c)))
            hex += c;
    }

    if (hex.length() % 2 != 0)
        throw std::invalid_argument("Hex string length must be even");
    if (!isHexString(hex))
        throw std::invalid_argument("Invalid hex character in OctetString::fromHex");
    std::vector<uint8_t> bytes;
    bytes.reserve(hex.length() / 2);
    for (size_t i = 0; i < hex.length(); i += 2)
    {
        bytes.push_back(static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
    }
    return OctetString(std::move(bytes));
}

/**
 * @brief Create an OctetString from a plain (ASCII/UTF-8) string.
 * @param str The plain string.
 */
OctetString OctetString::fromString(const std::string &str)
{
    return OctetString(std::vector<uint8_t>(str.begin(), str.end()));
}

/**
 * @brief Create an OctetString from a raw byte buffer.
 * @param ptr Pointer to bytes.
 * @param len Number of bytes.
 */
OctetString OctetString::fromBytes(const uint8_t *ptr, size_t len)
{
    return OctetString(std::vector<uint8_t>(ptr, ptr + len));
}

/**
 * @brief Create an OctetString from input, auto-detecting hex or plain string.
 * @param input The input string.
 * @details If the string has only hex digits and even length, treated as hex; otherwise as plain string.
 */
OctetString OctetString::fromAutoDetect(const std::string &input)
{
    return isHexString(input) ? fromHex(input) : fromString(input);
}

/**
 * @brief Check if the string is a valid hex string.
 * @param input Input string.
 * @return true if valid hex, false otherwise.
 */
bool OctetString::isHexString(const std::string &input)
{
    if (input.size() % 2 != 0)
        return false;
    return std::all_of(input.begin(), input.end(),
                        [](char c)
                        { return std::isxdigit(static_cast<unsigned char>(c)); });
}

/**
 * @brief Convert the octet string to a lowercase hex string.
 * @return Hex string representation.
 */
std::string OctetString::toHexString() const
{
    // Built in one allocation: a growing stream buffer would leave copies of the data behind.
    static const char digits[] = "0123456789abcdef";
    std::string hex(data.size() * 2, '0');
    for (size_t i = 0; i < data.size(); ++i)
    {
        hex[2 * i] = digits[data[i] >> 4];
        hex[2 * i + 1] = digits[data[i] & 0x0F];
    }
    return hex;
}

/**
 * @brief Convert to plain (ASCII/UTF-8) string.
 * @return Plain string.
 */
std::string OctetString::toString() const
{
    return std::string(data.begin(), data.end());
}

/**
 * @brief Get a printable version (non-printables as '.').
 * @return String with ASCII or '.'.
 */
std::string OctetString::printableString() const
{
    std::string out;
    for (uint8_t b : data)
        out += (b >= 0x20 && b <= 0x7E) ? static_cast<char>(b) : '.';
    return out;
}

/**
 * @brief Append another OctetString.
 * @param other The OctetString to append.
 */
void OctetString::append(const OctetString &other)
{
    if (data.size() + other.data.size() <= data.capacity() && this != &other)
    {
        data.insert(data.end(), other.data.begin(), other.data.end());
        return;
    }
    // Reallocate by hand so that the old buffer is wiped before it is freed.
    std::vector<uint8_t> joined;
    joined.reserve(data.size() + other.data.size());
    joined.insert(joined.end(), data.begin(), data.end());
    joined.insert(joined.end(), other.data.begin(), other.data.end());
    secureClear(data.data(), data.size());
    data = std::move(joined);
}

/**
 * @brief Append a single byte.
 * @param byte The byte to append.
 */
void OctetString::append(uint8_t byte)
{
    append(OctetString(std::vector<uint8_t>(1, byte)));
}

/**
 * @brief Get a subrange as a new OctetString.
 * @param start Start index.
 * @param len Number of bytes.
 * @return The slice as OctetString.
 */
OctetString OctetString::slice(size_t start, size_t len) const
{
    if (start >= data.size())
        return OctetString();
    size_t real_len = std::min(len, data.size() - start);
    return OctetString(std::vector<uint8_t>(data.begin() + start, data.begin() + start + real_len));
}

}
