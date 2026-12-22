/*
 * Copyright (C) 2025 raposeidon
 * Licensed under the Apache License, Version 2.0 (the "License");
*/

#pragma once
#include <openssl/crypto.h>

namespace eccsi_sakke::utils {

/**
 * @class WipeGuard
 * @brief Zeroizes a contiguous buffer (std::vector, std::string) when the scope ends.
 * @note Reserve or size the buffer before writing secrets: a reallocation leaves the old block unwiped.
 */
template <typename Buffer>
class WipeGuard {
public:
    explicit WipeGuard(Buffer& buffer) : buffer_(buffer) {}
    ~WipeGuard() { if (!buffer_.empty()) OPENSSL_cleanse(&buffer_[0], buffer_.size() * sizeof(buffer_[0])); }
    WipeGuard(const WipeGuard&) = delete;
    WipeGuard& operator=(const WipeGuard&) = delete;

private:
    Buffer& buffer_;
};

}
