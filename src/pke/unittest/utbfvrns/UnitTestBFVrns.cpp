//==================================================================================
// BSD 2-Clause License
//
// Copyright (c) 2014-2023, NJIT, Duality Technologies Inc. and other contributors
//
// All rights reserved.
//
// Author TPOC: contact@openfhe.org
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this
//    list of conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice,
//    this list of conditions and the following disclaimer in the documentation
//    and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
// AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
// IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
// FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
// DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
// CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
// OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
// OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//==================================================================================

#include "gtest/gtest.h"
#include "UnitTestCCParams.h"
#include "UnitTestCryptoContext.h"
#include "UnitTestUtils.h"
#include "gen-cryptocontext.h"

#include <chrono>
#include <iostream>
#include <iterator>
#include <vector>

using namespace lbcrypto;

//===========================================================================================================
enum TEST_CASE_TYPE : int {
    EVAL_FAST_ROTATION = 0,
    COMPRESSED_BFV     = 1,
};

static std::ostream& operator<<(std::ostream& os, const TEST_CASE_TYPE& type) {
    std::string typeName;
    switch (type) {
        case EVAL_FAST_ROTATION:
            typeName = "EVAL_FAST_ROTATION";
            break;
        case COMPRESSED_BFV:
            typeName = "COMPRESSED_BFV";
            break;
        default:
            typeName = "UNKNOWN";
            break;
    }
    return os << typeName;
}
//===========================================================================================================
struct TEST_CASE_UTBFVRNS {
    TEST_CASE_TYPE testCaseType;
    // test case description - MUST BE UNIQUE
    std::string description;

    UnitTestCCParams params;

    // additional test case data
    // ........

    std::string buildTestName() const {
        std::stringstream ss;
        ss << testCaseType << "_" << description;
        return ss.str();
    }
    std::string toString() const {
        std::stringstream ss;
        ss << "testCaseType [" << testCaseType << "], " << params.toString();
        return ss.str();
    }
};

// this lambda provides a name to be printed for every test run by INSTANTIATE_TEST_SUITE_P.
// the name MUST be constructed from digits, letters and '_' only
static auto testName = [](const testing::TestParamInfo<TEST_CASE_UTBFVRNS>& test) {
    return test.param.buildTestName();
};

static std::ostream& operator<<(std::ostream& os, const TEST_CASE_UTBFVRNS& test) {
    return os << test.toString();
}
//===========================================================================================================
constexpr usint MULDEPTH = 7;
constexpr usint PTM      = 65537;
// clang-format off
static std::vector<TEST_CASE_UTBFVRNS> testCases = {
    // TestType,         Descr,  Scheme,        RDim, MultDepth, SModSize, DSize, BatchSz, SecKeyDist, MaxRelinSkDeg, FModSize, SecLvl, KSTech, ScalTech, LDigits, PtMod, StdDev, EvalAddCt, KSCt, MultTech,         EncTech, PREMode
    { EVAL_FAST_ROTATION, "01", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   BV,     DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQLEVELED, DFLT,    DFLT}},
    { EVAL_FAST_ROTATION, "02", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   HYBRID, DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQLEVELED, DFLT,    DFLT}},
    { EVAL_FAST_ROTATION, "03", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   BV,     DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQ, DFLT,    DFLT}},
    { EVAL_FAST_ROTATION, "04", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   HYBRID, DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQ, DFLT,    DFLT}},
    { EVAL_FAST_ROTATION, "05", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   BV,     DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPS, DFLT,    DFLT}},
    { EVAL_FAST_ROTATION, "06", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   HYBRID, DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPS, DFLT,    DFLT}},
    { EVAL_FAST_ROTATION, "07", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   BV,     DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, BEHZ, DFLT,    DFLT}},
    { EVAL_FAST_ROTATION, "08", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   HYBRID, DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, BEHZ, DFLT,    DFLT}},
    { COMPRESSED_BFV,     "01", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   BV,     DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQLEVELED, DFLT,    DFLT}},
    { COMPRESSED_BFV,     "02", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   HYBRID, DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQLEVELED, DFLT,    DFLT}},
    { COMPRESSED_BFV,     "03", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   BV,     DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQ, DFLT,    DFLT}},
    { COMPRESSED_BFV,     "04", {BFVRNS_SCHEME, DFLT, MULDEPTH,  DFLT,     DFLT,  DFLT,    DFLT,       DFLT,          DFLT,     DFLT,   HYBRID, DFLT,     DFLT,    PTM,   DFLT,   DFLT,      DFLT, HPSPOVERQ, DFLT,    DFLT}},
    // ==========================================
};
// clang-format on
//===========================================================================================================
class UTBFVRNS : public ::testing::TestWithParam<TEST_CASE_UTBFVRNS> {
    using Element = DCRTPoly;

    // The precision after which we consider two values equal.
    // This is necessary because BFV works for approximate numbers.
    const double eps = EPSILON;

protected:
    void SetUp() {
        OpenFHEParallelControls.UnitTestStart();
    }

    void TearDown() {
        CryptoContextFactory<DCRTPoly>::ReleaseAllContexts();
        OpenFHEParallelControls.UnitTestStop();
    }

    void UnitTest_EvalFastRotation(const TEST_CASE_UTBFVRNS& testData, const std::string& failmsg = std::string()) {
        try {
            CryptoContext<Element> cc(UnitTestGenerateContext(testData.params));

            KeyPair<DCRTPoly> keyPair = cc->KeyGen();

            // Generate the relinearization key
            cc->EvalMultKeyGen(keyPair.secretKey);

            // Generate the rotation evaluation keys
            cc->EvalRotateKeyGen(keyPair.secretKey, {1, 2, -1, -2});

            std::vector<int64_t> vectorOfInts1 = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
            Plaintext plaintext1               = cc->MakePackedPlaintext(vectorOfInts1);
            auto ciphertext1                   = cc->Encrypt(keyPair.publicKey, plaintext1);

            std::vector<int64_t> vectorOfInts2 = {3, 2, 1, 4, 5, 6, 7, 8, 9, 10, 11, 12};
            Plaintext plaintext2               = cc->MakePackedPlaintext(vectorOfInts2);
            auto ciphertext2                   = cc->Encrypt(keyPair.publicKey, plaintext2);

            std::vector<int64_t> vectorOfInts3 = {1, 2, 5, 2, 5, 6, 7, 8, 9, 10, 11, 12};
            Plaintext plaintext3               = cc->MakePackedPlaintext(vectorOfInts3);
            auto ciphertext3                   = cc->Encrypt(keyPair.publicKey, plaintext3);

            // Homomorphic multiplications (do enough to drop some levels)
            auto ciphertextMul12      = cc->EvalMult(ciphertext1, ciphertext2);
            auto ciphertextMultResult = cc->EvalMult(ciphertextMul12, ciphertext3);
            ciphertextMultResult      = cc->EvalSquare(ciphertextMultResult);
            ciphertextMultResult      = cc->EvalSquare(ciphertextMultResult);

            auto digits      = cc->EvalFastRotationPrecompute(ciphertextMul12);
            auto digits2     = cc->EvalFastRotationPrecompute(ciphertextMultResult);
            const uint32_t M = cc->GetCyclotomicOrder();

            auto ciphertextRot1 = cc->EvalFastRotation(ciphertextMul12, 1, M, digits);
            auto ciphertextRot2 = cc->EvalFastRotation(ciphertextMul12, -1, M, digits);
            auto ciphertextRot3 = cc->EvalFastRotation(ciphertextMultResult, 2, M, digits2);
            auto ciphertextRot4 = cc->EvalFastRotation(ciphertextMultResult, -2, M, digits2);

            // EvalFastRotate +1 (left rotation)
            std::vector<int64_t> expectedResults1 = {4, 3, 16, 25, 36, 49, 64, 81, 100, 121, 144, 0};
            Plaintext plaintextRot1;
            cc->Decrypt(keyPair.secretKey, ciphertextRot1, &plaintextRot1);
            plaintextRot1->SetLength(vectorOfInts1.size());
            auto results1 = plaintextRot1->GetPackedValue();
            checkEquality(results1, expectedResults1, eps, failmsg + " EvalFastRotation(+1) failed");

            // EvalFastRotate -1 (right rotation)
            std::vector<int64_t> expectedResults2 = {0, 3, 4, 3, 16, 25, 36, 49, 64, 81, 100, 121};
            Plaintext plaintextRot2;
            cc->Decrypt(keyPair.secretKey, ciphertextRot2, &plaintextRot2);
            plaintextRot2->SetLength(vectorOfInts1.size());
            auto results2 = plaintextRot2->GetPackedValue();
            checkEquality(results2, expectedResults2, eps, failmsg + " EvalFastRotation(-1) failed");

            // EvalFastRotate +2 (left rotation)
            std::vector<int64_t> expectedResults3 = {-14912, -16,   15300, -29119, 3875, 16,
                                                     -2298,  15428, -8061, 5916,   0,    0};
            Plaintext plaintextRot3;
            cc->Decrypt(keyPair.secretKey, ciphertextRot3, &plaintextRot3);
            plaintextRot3->SetLength(vectorOfInts1.size());
            auto results3 = plaintextRot3->GetPackedValue();
            checkEquality(results3, expectedResults3, eps, failmsg + " EvalFastRotation(+2) failed");

            // EvalFastRotate -2 (right rotation)
            std::vector<int64_t> expectedResults4 = {0,     0,      81,   4096, -14912, -16,
                                                     15300, -29119, 3875, 16,   -2298,  15428};
            Plaintext plaintextRot4;
            cc->Decrypt(keyPair.secretKey, ciphertextRot4, &plaintextRot4);
            plaintextRot4->SetLength(vectorOfInts1.size());
            auto results4 = plaintextRot4->GetPackedValue();
            checkEquality(results4, expectedResults4, eps, failmsg + " EvalFastRotation(-2) failed");
        }
        catch (std::exception& e) {
            std::cerr << "Exception thrown from " << __func__ << "(): " << e.what() << std::endl;
            // make it fail
            EXPECT_TRUE(0 == 1) << failmsg;
        }
        catch (...) {
            UNIT_TEST_HANDLE_ALL_EXCEPTIONS;
        }
    }

    void UnitTest_CompressedBFV(const TEST_CASE_UTBFVRNS& testData, const std::string& failmsg = std::string()) {
        try {
            CryptoContext<Element> cc(UnitTestGenerateContext(testData.params));

            KeyPair<DCRTPoly> keyPair = cc->KeyGen();

            // Generate the relinearization key
            cc->EvalMultKeyGen(keyPair.secretKey);

            // Generate the rotation evaluation keys
            cc->EvalRotateKeyGen(keyPair.secretKey, {1});

            std::vector<int64_t> vectorOfInts1 = {1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 11, 12};
            Plaintext plaintext1               = cc->MakePackedPlaintext(vectorOfInts1, 1, 1);
            auto ciphertext1                   = cc->Encrypt(keyPair.publicKey, plaintext1);

            std::vector<int64_t> vectorOfInts2 = {3, 2, 1, 4, 5, 6, 7, 8, 9, 10, 11, 12};
            Plaintext plaintext2               = cc->MakePackedPlaintext(vectorOfInts2, 1, 1);
            auto ciphertext2                   = cc->Encrypt(keyPair.publicKey, plaintext2);

            std::vector<int64_t> vectorOfInts3 = {1, 2, 5, 2, 5, 6, 7, 8, 9, 9, 11, 12};
            Plaintext plaintext3               = cc->MakePackedPlaintext(vectorOfInts3, 1, 1);
            auto ciphertext3                   = cc->Encrypt(keyPair.publicKey, plaintext3);

            // Homomorphic multiplications (do enough to drop some levels)
            auto ciphertextMul12           = cc->EvalMult(ciphertext1, ciphertext2);
            auto ciphertextMultResult      = cc->EvalMult(ciphertextMul12, ciphertext3);
            auto ciphertextMultCompressed1 = cc->Compress(ciphertextMultResult, 1);
            auto ciphertextMultCompressed2 = cc->Compress(ciphertextMultResult, 2);
            auto ciphertextSquareResult    = cc->EvalSquare(ciphertext1);

            auto digits      = cc->EvalFastRotationPrecompute(ciphertextMul12);
            const uint32_t M = cc->GetCyclotomicOrder();

            auto ciphertextRot1 = cc->EvalFastRotation(ciphertextMul12, 1, M, digits);
            auto ciphertextRot2 = cc->EvalRotate(ciphertextMul12, 1);

            auto ciphertextPtxtMult = cc->EvalMult(ciphertext1, plaintext2);

            auto ciphertextPtxtAdd = cc->EvalAdd(ciphertext1, plaintext2);

            // Multiplication
            std::vector<int64_t> expectedResults1 = {3, 8, 15, 32, 125, 216, 343, 512, 729, 990, 1331, 1728};
            Plaintext plaintextMult;
            cc->Decrypt(keyPair.secretKey, ciphertextMultResult, &plaintextMult);
            plaintextMult->SetLength(vectorOfInts1.size());
            auto results1 = plaintextMult->GetPackedValue();
            checkEquality(results1, expectedResults1, eps, failmsg + " EvalMult failed");

            // Squaring
            expectedResults1 = {1, 4, 9, 16, 25, 36, 49, 64, 81, 121, 121, 144};
            Plaintext plaintextSquare;
            cc->Decrypt(keyPair.secretKey, ciphertextSquareResult, &plaintextSquare);
            plaintextSquare->SetLength(vectorOfInts1.size());
            results1 = plaintextSquare->GetPackedValue();
            checkEquality(results1, expectedResults1, eps, failmsg + " EvalSquare failed");

            // Fast Rotation
            expectedResults1 = {4, 3, 16, 25, 36, 49, 64, 81, 110, 121, 144, 0};
            Plaintext plaintextRot1;
            cc->Decrypt(keyPair.secretKey, ciphertextRot1, &plaintextRot1);
            plaintextRot1->SetLength(vectorOfInts1.size());
            results1 = plaintextRot1->GetPackedValue();
            checkEquality(results1, expectedResults1, eps, failmsg + " EvalFastRotation failed");

            // Rotation
            expectedResults1 = {4, 3, 16, 25, 36, 49, 64, 81, 110, 121, 144, 0};
            Plaintext plaintextRot2;
            cc->Decrypt(keyPair.secretKey, ciphertextRot2, &plaintextRot2);
            plaintextRot2->SetLength(vectorOfInts1.size());
            results1 = plaintextRot2->GetPackedValue();
            checkEquality(results1, expectedResults1, eps, failmsg + " EvalRotate failed");

            // Multiplication by plaintext
            expectedResults1 = {3, 4, 3, 16, 25, 36, 49, 64, 81, 110, 121, 144};
            Plaintext plaintextPtxtMult;
            cc->Decrypt(keyPair.secretKey, ciphertextPtxtMult, &plaintextPtxtMult);
            plaintextPtxtMult->SetLength(vectorOfInts1.size());
            results1 = plaintextPtxtMult->GetPackedValue();
            checkEquality(results1, expectedResults1, eps, failmsg + " EvalMult with plaintext failed");

            // Addition of a plaintext
            expectedResults1 = {4, 4, 4, 8, 10, 12, 14, 16, 18, 21, 22, 24};
            Plaintext plaintextPtxtAdd;
            cc->Decrypt(keyPair.secretKey, ciphertextPtxtAdd, &plaintextPtxtAdd);
            plaintextPtxtAdd->SetLength(vectorOfInts1.size());
            results1 = plaintextPtxtAdd->GetPackedValue();
            checkEquality(results1, expectedResults1, eps, failmsg + " EvalAdd with plaintext failed");

            // Multiplication - compressed to 1
            expectedResults1 = {3, 8, 15, 32, 125, 216, 343, 512, 729, 990, 1331, 1728};
            Plaintext plaintextMultComp1;
            cc->Decrypt(keyPair.secretKey, ciphertextMultCompressed1, &plaintextMultComp1);
            plaintextMultComp1->SetLength(vectorOfInts1.size());
            results1 = plaintextMultComp1->GetPackedValue();
            checkEquality(results1, expectedResults1, eps, failmsg + " EvalMult compressed to 1 RNS limb failed");

            // Multiplication - compressed to 2
            expectedResults1 = {3, 8, 15, 32, 125, 216, 343, 512, 729, 990, 1331, 1728};
            Plaintext plaintextMultComp2;
            cc->Decrypt(keyPair.secretKey, ciphertextMultCompressed2, &plaintextMultComp2);
            plaintextMultComp2->SetLength(vectorOfInts1.size());
            results1 = plaintextMultComp2->GetPackedValue();
            checkEquality(results1, expectedResults1, eps, failmsg + " EvalMult compressed to 2 RNS limbs failed");
        }
        catch (std::exception& e) {
            std::cerr << "Exception thrown from " << __func__ << "(): " << e.what() << std::endl;
            // make it fail
            EXPECT_TRUE(0 == 1) << failmsg;
        }
        catch (...) {
            UNIT_TEST_HANDLE_ALL_EXCEPTIONS;
        }
    }
};
//===========================================================================================================
TEST_P(UTBFVRNS, BFVRNS) {
    setupSignals();
    auto test = GetParam();

    switch (test.testCaseType) {
        case EVAL_FAST_ROTATION:
            UnitTest_EvalFastRotation(test, test.buildTestName());
            break;
        case COMPRESSED_BFV:
            UnitTest_CompressedBFV(test, test.buildTestName());
            break;
        default:
            break;
    }
}

INSTANTIATE_TEST_SUITE_P(UnitTests, UTBFVRNS, ::testing::ValuesIn(testCases), testName);

static int64_t ModPositive(int64_t value, uint64_t modulus) {
    int64_t result = value % static_cast<int64_t>(modulus);
    if (result < 0)
        result += static_cast<int64_t>(modulus);
    return result;
}

static std::vector<int64_t> MakeQuarticValues(size_t slots, uint64_t base) {
    const uint64_t modulus = base * base * base * base;
    const int64_t center = static_cast<int64_t>(base / 2);
    std::vector<int64_t> values(slots);

    for (size_t i = 0; i < slots; ++i) {
        const int64_t digit0 = static_cast<int64_t>(i % base) - center;
        const int64_t digit1 = static_cast<int64_t>((2 * i + 1) % base) - center;
        const int64_t digit2 = static_cast<int64_t>((3 * i + 2) % base) - center;
        const int64_t digit3 = static_cast<int64_t>((5 * i + 3) % base) - center;
        const int64_t value = digit0 + base * digit1 + base * base * digit2 + base * base * base * digit3;
        values[i] = ModPositive(value, modulus);
    }

    return values;
}

static std::vector<std::vector<int64_t>> MakeQuarticDigits(size_t slots, uint64_t base) {
    const int64_t center = static_cast<int64_t>(base / 2);
    std::vector<std::vector<int64_t>> digits(4, std::vector<int64_t>(slots));

    for (size_t i = 0; i < slots; ++i) {
        digits[0][i] = static_cast<int64_t>(i % base) - center;
        digits[1][i] = static_cast<int64_t>((2 * i + 1) % base) - center;
        digits[2][i] = static_cast<int64_t>((3 * i + 2) % base) - center;
        digits[3][i] = static_cast<int64_t>((5 * i + 3) % base) - center;
    }

    return digits;
}

static std::vector<int64_t> MakeCubicValues(size_t slots, uint64_t base) {
    const uint64_t modulus = base * base * base;
    const int64_t center = static_cast<int64_t>(base / 2);
    std::vector<int64_t> values(slots);

    for (size_t i = 0; i < slots; ++i) {
        const int64_t digit0 = static_cast<int64_t>(i % base) - center;
        const int64_t digit1 = static_cast<int64_t>((2 * i + 1) % base) - center;
        const int64_t digit2 = static_cast<int64_t>((3 * i + 2) % base) - center;
        const int64_t value  = digit0 + base * digit1 + base * base * digit2;
        values[i] = ModPositive(value, modulus);
    }

    return values;
}

static std::vector<std::vector<int64_t>> MakeCubicDigits(size_t slots, uint64_t base) {
    const int64_t center = static_cast<int64_t>(base / 2);
    std::vector<std::vector<int64_t>> digits(3, std::vector<int64_t>(slots));

    for (size_t i = 0; i < slots; ++i) {
        digits[0][i] = static_cast<int64_t>(i % base) - center;
        digits[1][i] = static_cast<int64_t>((2 * i + 1) % base) - center;
        digits[2][i] = static_cast<int64_t>((3 * i + 2) % base) - center;
    }

    return digits;
}

static std::vector<int64_t> ExpectedComparison(const std::vector<int64_t>& lhs, const std::vector<int64_t>& rhs,
                                               const std::string& op) {
    std::vector<int64_t> expected(lhs.size());
    for (size_t i = 0; i < lhs.size(); ++i) {
        if (op == "lt")
            expected[i] = lhs[i] < rhs[i] ? 1 : 0;
        else if (op == "gt")
            expected[i] = lhs[i] > rhs[i] ? 1 : 0;
        else
            expected[i] = lhs[i] == rhs[i] ? 1 : 0;
    }
    return expected;
}

static std::vector<int64_t> MakeShiftedComparisonValues(const std::vector<int64_t>& lhs, uint64_t modulus,
                                                        int64_t shift) {
    std::vector<int64_t> rhs(lhs.size());
    for (size_t i = 0; i < lhs.size(); ++i) {
        if (i % 5 == 0)
            rhs[i] = lhs[i];
        else if (i % 2 == 0)
            rhs[i] = ModPositive(lhs[i] + shift, modulus);
        else
            rhs[i] = ModPositive(lhs[i] - shift, modulus);
    }
    return rhs;
}

static std::vector<int64_t> MakeLargePrimeFieldValues(size_t slots, uint64_t modulus) {
    std::vector<int64_t> values(slots);
    for (size_t i = 0; i < slots; ++i)
        values[i] = 28 + static_cast<int64_t>((2 * i + 17) % (modulus - 56));
    return values;
}

template <typename Func>
static auto MeasureUniversalBGVOperation(const std::string& label, Func&& func) {
    const auto start = std::chrono::steady_clock::now();
    auto result      = func();
    const auto end   = std::chrono::steady_clock::now();
    const auto ms    = std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count();
    std::cout << "[Universal-BGV benchmark] " << label << ": " << ms << " ms" << std::endl;
    return result;
}

TEST(UTBFVRNS_UNIVERSAL_BGV, PrimeFieldComparisonsComparePackedSlots) {
    setupSignals();

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(17);
    parameters.SetMultiplicativeDepth(20);
    parameters.SetRingDim(8);
    parameters.SetBatchSize(4);
    parameters.SetSecurityLevel(HEStd_NotSet);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto keys = cc->KeyGen();
    cc->EvalMultKeyGen(keys.secretKey);

    std::vector<int64_t> lhsValues = {0, 1, 2, 3};
    std::vector<int64_t> rhsValues = {1, 1, 0, 2};
    auto lhs                       = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(lhsValues));
    auto rhs                       = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(rhsValues));

    struct ComparisonCase {
        Ciphertext<DCRTPoly> ciphertext;
        std::vector<int64_t> expected;
        std::string message;
    };

    std::vector<ComparisonCase> cases = {
        {cc->EvalUniversalBGVLessThan(lhs, rhs, lhsValues.size()), {1, 0, 0, 0},
         "BFV EvalUniversalBGVLessThan failed"},
        {cc->EvalUniversalBGVGreaterThan(lhs, rhs, lhsValues.size()), {0, 0, 1, 1},
         "BFV EvalUniversalBGVGreaterThan failed"},
        {cc->EvalUniversalBGVEqual(lhs, rhs, lhsValues.size()), {0, 1, 0, 0},
         "BFV EvalUniversalBGVEqual failed"},
        {cc->EvalUniversalBGVNotEqual(lhs, rhs, lhsValues.size()), {1, 0, 1, 1},
         "BFV EvalUniversalBGVNotEqual failed"},
        {cc->EvalUniversalBGVLessThanOrEqual(lhs, rhs, lhsValues.size()), {1, 1, 0, 0},
         "BFV EvalUniversalBGVLessThanOrEqual failed"},
        {cc->EvalUniversalBGVGreaterThanOrEqual(lhs, rhs, lhsValues.size()), {0, 1, 1, 1},
         "BFV EvalUniversalBGVGreaterThanOrEqual failed"},
    };

    for (const auto& testCase : cases) {
        Plaintext result;
        cc->Decrypt(keys.secretKey, testCase.ciphertext, &result);
        result->SetLength(lhsValues.size());
        checkEquality(result->GetPackedValue(), testCase.expected, EPSILON, testCase.message);
    }

    auto lessThan = cc->EvalUniversalBGVLessThan(lhs, rhs, lhsValues.size());
    auto payload  = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext({5, 6, 7, 8}));
    auto bias     = cc->MakePackedPlaintext({1, 1, 1, 1});
    auto masked   = cc->EvalAdd(cc->EvalMult(lessThan, payload), bias);

    Plaintext maskedResult;
    cc->Decrypt(keys.secretKey, masked, &maskedResult);
    maskedResult->SetLength(lhsValues.size());
    checkEquality(maskedResult->GetPackedValue(), {6, 1, 1, 1}, EPSILON,
                  "BFV EvalUniversalBGVLessThan result did not compose with EvalMult/EvalAdd");
}

TEST(UTBFVRNS_UNIVERSAL_BGV, PrimeFieldCompareAllDerivesAllPredicates) {
    setupSignals();

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(17);
    parameters.SetMultiplicativeDepth(20);
    parameters.SetRingDim(8);
    parameters.SetBatchSize(4);
    parameters.SetSecurityLevel(HEStd_NotSet);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto keys = cc->KeyGen();
    cc->EvalMultKeyGen(keys.secretKey);

    std::vector<int64_t> lhsValues = {0, 1, 2, 3};
    std::vector<int64_t> rhsValues = {1, 1, 0, 2};
    auto lhs                       = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(lhsValues));
    auto rhs                       = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(rhsValues));
    auto comparisons               = cc->EvalUniversalBGVCompare(lhs, rhs, lhsValues.size());

    struct ComparisonCase {
        Ciphertext<DCRTPoly> ciphertext;
        std::vector<int64_t> expected;
        std::string message;
    };

    std::vector<ComparisonCase> cases = {
        {comparisons.lessThan, {1, 0, 0, 0}, "BFV EvalUniversalBGVCompare less-than failed"},
        {comparisons.greaterThan, {0, 0, 1, 1}, "BFV EvalUniversalBGVCompare greater-than failed"},
        {comparisons.equal, {0, 1, 0, 0}, "BFV EvalUniversalBGVCompare equal failed"},
        {comparisons.notEqual, {1, 0, 1, 1}, "BFV EvalUniversalBGVCompare not-equal failed"},
        {comparisons.lessThanOrEqual, {1, 1, 0, 0}, "BFV EvalUniversalBGVCompare less-than-or-equal failed"},
        {comparisons.greaterThanOrEqual, {0, 1, 1, 1},
         "BFV EvalUniversalBGVCompare greater-than-or-equal failed"},
    };

    for (const auto& testCase : cases) {
        Plaintext result;
        cc->Decrypt(keys.secretKey, testCase.ciphertext, &result);
        result->SetLength(lhsValues.size());
        checkEquality(result->GetPackedValue(), testCase.expected, EPSILON, testCase.message);
    }
}

TEST(UTBFVRNS_UNIVERSAL_BGV, DISABLED_LargePrimeFieldComparesOneHundredTwentyEightPackedSlots) {
    setupSignals();

    const uint32_t ringDim = 128;
    const uint32_t slots   = ringDim;
    const uint64_t modulus = 257;

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(modulus);
    parameters.SetMultiplicativeDepth(30);
    parameters.SetRingDim(ringDim);
    parameters.SetBatchSize(slots);
    parameters.SetSecurityLevel(HEStd_NotSet);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto keys = cc->KeyGen();
    cc->EvalMultKeyGen(keys.secretKey);

    auto lhsValues = MakeLargePrimeFieldValues(slots, modulus);
    auto rhsValues = MakeShiftedComparisonValues(lhsValues, modulus, 1);
    auto lhs = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(lhsValues));
    auto rhs = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(rhsValues));

    Plaintext result;
    cc->Decrypt(keys.secretKey, cc->EvalUniversalBGVLessThan(lhs, rhs, slots), &result);
    result->SetLength(slots);
    checkEquality(result->GetPackedValue(), ExpectedComparison(lhsValues, rhsValues, "lt"), EPSILON,
                  "BFV p=257 EvalUniversalBGVLessThan failed across 128 packed slots");
}

TEST(UTBFVRNS_UNIVERSAL_BGV, DISABLED_BenchmarkLargePrimeFieldPackedSlots) {
    setupSignals();

    const uint32_t ringDim = 128;
    const uint32_t slots   = ringDim;
    const uint64_t modulus = 257;

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(modulus);
    parameters.SetMultiplicativeDepth(30);
    parameters.SetRingDim(ringDim);
    parameters.SetBatchSize(slots);
    parameters.SetSecurityLevel(HEStd_NotSet);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto keys = cc->KeyGen();
    cc->EvalMultKeyGen(keys.secretKey);

    auto lhsValues = MakeLargePrimeFieldValues(slots, modulus);
    auto rhsValues = MakeShiftedComparisonValues(lhsValues, modulus, 1);
    auto lhs       = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(lhsValues));
    auto rhs       = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(rhsValues));

    auto lessThan = MeasureUniversalBGVOperation("BFV p=257 r=1 N=128 slots=128 less-than", [&]() {
        return cc->EvalUniversalBGVLessThan(lhs, rhs, slots);
    });

    Plaintext lessThanResult;
    cc->Decrypt(keys.secretKey, lessThan, &lessThanResult);
    lessThanResult->SetLength(slots);
    checkEquality(lessThanResult->GetPackedValue(), ExpectedComparison(lhsValues, rhsValues, "lt"), EPSILON,
                  "BFV benchmark p=257 EvalUniversalBGVLessThan failed across 128 packed slots");

    auto equal = MeasureUniversalBGVOperation("BFV p=257 r=1 N=128 slots=128 equal", [&]() {
        return cc->EvalUniversalBGVEqual(lhs, rhs, slots);
    });

    Plaintext equalResult;
    cc->Decrypt(keys.secretKey, equal, &equalResult);
    equalResult->SetLength(slots);
    checkEquality(equalResult->GetPackedValue(), ExpectedComparison(lhsValues, rhsValues, "eq"), EPSILON,
                  "BFV benchmark p=257 EvalUniversalBGVEqual failed across 128 packed slots");

    auto compareAll = MeasureUniversalBGVOperation("BFV p=257 r=1 N=128 slots=128 compare-all", [&]() {
        return cc->EvalUniversalBGVCompare(lhs, rhs, slots);
    });

    Plaintext greaterThanResult;
    cc->Decrypt(keys.secretKey, compareAll.greaterThan, &greaterThanResult);
    greaterThanResult->SetLength(slots);
    checkEquality(greaterThanResult->GetPackedValue(), ExpectedComparison(lhsValues, rhsValues, "gt"), EPSILON,
                  "BFV benchmark p=257 EvalUniversalBGVCompare greater-than failed across 128 packed slots");
}

TEST(UTBFVRNS_UNIVERSAL_BGV, PrimeFieldLessThanRejectsMissingEvalMultKey) {
    setupSignals();

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(17);
    parameters.SetMultiplicativeDepth(20);
    parameters.SetRingDim(8);
    parameters.SetBatchSize(2);
    parameters.SetSecurityLevel(HEStd_NotSet);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto keys = cc->KeyGen();
    auto lhs  = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext({0, 1}));
    auto rhs  = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext({1, 0}));

    EXPECT_THROW(cc->EvalUniversalBGVLessThan(lhs, rhs, 2), OpenFHEException);
}

TEST(UTBFVRNS_UNIVERSAL_BGV, DigitVectorComparisonsComparePackedSlots) {
    setupSignals();

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(17);
    parameters.SetMultiplicativeDepth(40);
    parameters.SetRingDim(8);
    parameters.SetBatchSize(4);
    parameters.SetSecurityLevel(HEStd_NotSet);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto keys = cc->KeyGen();
    cc->EvalMultKeyGen(keys.secretKey);

    std::vector<int64_t> lhsLow  = {3, 0, 5, 8};
    std::vector<int64_t> lhsHigh = {1, 2, 1, 0};
    std::vector<int64_t> rhsLow  = {4, 8, 5, 7};
    std::vector<int64_t> rhsHigh = {1, 1, 1, 0};

    std::vector<Ciphertext<DCRTPoly>> lhsDigits = {
        cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(lhsLow)),
        cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(lhsHigh)),
    };
    std::vector<Ciphertext<DCRTPoly>> rhsDigits = {
        cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(rhsLow)),
        cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(rhsHigh)),
    };

    struct ComparisonCase {
        Ciphertext<DCRTPoly> ciphertext;
        std::vector<int64_t> expected;
        std::string message;
    };

    std::vector<ComparisonCase> cases = {
        {cc->EvalUniversalBGVDigitLessThan(lhsDigits, rhsDigits, lhsLow.size()), {1, 0, 0, 0},
         "BFV EvalUniversalBGVDigitLessThan failed"},
        {cc->EvalUniversalBGVDigitGreaterThan(lhsDigits, rhsDigits, lhsLow.size()), {0, 1, 0, 1},
         "BFV EvalUniversalBGVDigitGreaterThan failed"},
        {cc->EvalUniversalBGVDigitEqual(lhsDigits, rhsDigits, lhsLow.size()), {0, 0, 1, 0},
         "BFV EvalUniversalBGVDigitEqual failed"},
    };

    for (const auto& testCase : cases) {
        Plaintext result;
        cc->Decrypt(keys.secretKey, testCase.ciphertext, &result);
        result->SetLength(lhsLow.size());
        checkEquality(result->GetPackedValue(), testCase.expected, EPSILON, testCase.message);
    }
}

TEST(UTBFVRNS_UNIVERSAL_BGV, PrimePowerReduceExtractsBalancedDigits) {
    setupSignals();

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(17 * 17);
    parameters.SetMultiplicativeDepth(40);
    parameters.SetRingDim(8);
    parameters.SetBatchSize(4);
    parameters.SetSecurityLevel(HEStd_NotSet);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto keys = cc->KeyGen();
    cc->EvalMultKeyGen(keys.secretKey);

    std::vector<int64_t> values = {0, 1, 18, 200};
    auto ciphertext             = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(values));
    auto digits                 = cc->EvalUniversalBGVReduceDigits(ciphertext, values.size());

    ASSERT_EQ(digits.size(), 2);

    const std::vector<std::vector<int64_t>> expected = {
        {0, 1, 1, -4},
        {0, 0, 1, -5},
    };

    for (size_t i = 0; i < digits.size(); ++i) {
        Plaintext result;
        cc->Decrypt(keys.secretKey, digits[i], &result);
        result->SetLength(values.size());
        checkEquality(result->GetPackedValue(), expected[i], EPSILON,
                      "BFV p^2 EvalUniversalBGVReduceDigits failed at digit " + std::to_string(i));
    }
}

TEST(UTBFVRNS_UNIVERSAL_BGV, PrimePowerComparisonsComparePackedSlots) {
    setupSignals();

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(17 * 17);
    parameters.SetMultiplicativeDepth(80);
    parameters.SetRingDim(8);
    parameters.SetBatchSize(4);
    parameters.SetSecurityLevel(HEStd_NotSet);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto keys = cc->KeyGen();
    cc->EvalMultKeyGen(keys.secretKey);

    std::vector<int64_t> lhsValues = {0, 1, 18, 200};
    std::vector<int64_t> rhsValues = {1, 1, 17, 201};
    auto lhs                       = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(lhsValues));
    auto rhs                       = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(rhsValues));

    struct ComparisonCase {
        Ciphertext<DCRTPoly> ciphertext;
        std::vector<int64_t> expected;
        std::string message;
    };

    auto lt = cc->EvalUniversalBGVLessThan(lhs, rhs, lhsValues.size());

    std::vector<ComparisonCase> cases = {
        {lt, {1, 0, 0, 1}, "BFV p^2 EvalUniversalBGVLessThan failed"},
        {cc->EvalUniversalBGVGreaterThan(lhs, rhs, lhsValues.size()), {0, 0, 1, 0},
         "BFV p^2 EvalUniversalBGVGreaterThan failed"},
        {cc->EvalUniversalBGVEqual(lhs, rhs, lhsValues.size()), {0, 1, 0, 0},
         "BFV p^2 EvalUniversalBGVEqual failed"},
        {cc->EvalUniversalBGVNotEqual(lhs, rhs, lhsValues.size()), {1, 0, 1, 1},
         "BFV p^2 EvalUniversalBGVNotEqual failed"},
        {cc->EvalUniversalBGVLessThanOrEqual(lhs, rhs, lhsValues.size()), {1, 1, 0, 1},
         "BFV p^2 EvalUniversalBGVLessThanOrEqual failed"},
        {cc->EvalUniversalBGVGreaterThanOrEqual(lhs, rhs, lhsValues.size()), {0, 1, 1, 0},
         "BFV p^2 EvalUniversalBGVGreaterThanOrEqual failed"},
    };

    for (const auto& testCase : cases) {
        Plaintext result;
        cc->Decrypt(keys.secretKey, testCase.ciphertext, &result);
        result->SetLength(lhsValues.size());
        checkEquality(result->GetPackedValue(), testCase.expected, EPSILON, testCase.message);
    }

    auto payload = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext({5, 6, 7, 8}));
    auto bias    = cc->MakePackedPlaintext({1, 1, 1, 1});
    auto masked  = cc->EvalAdd(cc->EvalMult(lt, payload), bias);

    Plaintext maskedResult;
    cc->Decrypt(keys.secretKey, masked, &maskedResult);
    maskedResult->SetLength(lhsValues.size());
    checkEquality(maskedResult->GetPackedValue(), {6, 1, 1, 9}, EPSILON,
                  "BFV p^2 EvalUniversalBGVLessThan result did not compose with EvalMult/EvalAdd");
}

TEST(UTBFVRNS_UNIVERSAL_BGV, PrimePowerCompareAllDerivesAllPredicates) {
    setupSignals();

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(5 * 5);
    parameters.SetMultiplicativeDepth(60);
    parameters.SetRingDim(2);
    parameters.SetBatchSize(2);
    parameters.SetSecurityLevel(HEStd_NotSet);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto keys = cc->KeyGen();
    cc->EvalMultKeyGen(keys.secretKey);

    std::vector<int64_t> lhsValues = {1, 20};
    std::vector<int64_t> rhsValues = {2, 20};
    auto lhs                       = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(lhsValues));
    auto rhs                       = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(rhsValues));
    auto comparisons               = cc->EvalUniversalBGVCompare(lhs, rhs, lhsValues.size());

    EXPECT_EQ(comparisons.lessThan->GetPlaintextSpace(), 5 * 5);
    EXPECT_EQ(comparisons.equal->GetPlaintextSpace(), 5 * 5);

    struct ComparisonCase {
        Ciphertext<DCRTPoly> ciphertext;
        std::vector<int64_t> expected;
        std::string message;
    };

    std::vector<ComparisonCase> cases = {
        {comparisons.lessThan, {1, 0}, "BFV p^2 EvalUniversalBGVCompare less-than failed"},
        {comparisons.greaterThan, {0, 0}, "BFV p^2 EvalUniversalBGVCompare greater-than failed"},
        {comparisons.equal, {0, 1}, "BFV p^2 EvalUniversalBGVCompare equal failed"},
        {comparisons.notEqual, {1, 0}, "BFV p^2 EvalUniversalBGVCompare not-equal failed"},
        {comparisons.lessThanOrEqual, {1, 1}, "BFV p^2 EvalUniversalBGVCompare less-than-or-equal failed"},
        {comparisons.greaterThanOrEqual, {0, 1}, "BFV p^2 EvalUniversalBGVCompare greater-than-or-equal failed"},
    };

    for (const auto& testCase : cases) {
        Plaintext result;
        cc->Decrypt(keys.secretKey, testCase.ciphertext, &result);
        result->SetLength(lhsValues.size());
        checkEquality(result->GetPackedValue(), testCase.expected, EPSILON, testCase.message);
    }
}

TEST(UTBFVRNS_UNIVERSAL_BGV, CubicPrimePowerReduceExtractsBalancedDigits) {
    setupSignals();

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(17 * 17 * 17);
    parameters.SetMultiplicativeDepth(80);
    parameters.SetRingDim(8);
    parameters.SetBatchSize(4);
    parameters.SetSecurityLevel(HEStd_NotSet);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto keys = cc->KeyGen();
    cc->EvalMultKeyGen(keys.secretKey);

    std::vector<int64_t> values = {0, 1, 18, 200};
    auto ciphertext             = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(values));
    auto digits                 = cc->EvalUniversalBGVReduceDigits(ciphertext, values.size());

    ASSERT_EQ(digits.size(), 3);

    const std::vector<std::vector<int64_t>> expected = {
        {0, 1, 1, -4},
        {0, 0, 1, -5},
        {0, 0, 0, 1},
    };

    for (size_t i = 0; i < digits.size(); ++i) {
        Plaintext result;
        cc->Decrypt(keys.secretKey, digits[i], &result);
        result->SetLength(values.size());
        EXPECT_EQ(result->GetPackedValue(), expected[i])
            << "BFV p^3 EvalUniversalBGVReduceDigits failed at digit " << i;
    }
}

TEST(UTBFVRNS_UNIVERSAL_BGV, CubicPrimePowerComparisonsComparePackedSlots) {
    setupSignals();

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(17 * 17 * 17);
    parameters.SetMultiplicativeDepth(120);
    parameters.SetRingDim(8);
    parameters.SetBatchSize(4);
    parameters.SetSecurityLevel(HEStd_NotSet);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto keys = cc->KeyGen();
    cc->EvalMultKeyGen(keys.secretKey);

    std::vector<int64_t> lhsValues = {0, 1, 18, 200};
    std::vector<int64_t> rhsValues = {1, 1, 17, 201};
    auto lhs                       = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(lhsValues));
    auto rhs                       = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(rhsValues));

    struct ComparisonCase {
        Ciphertext<DCRTPoly> ciphertext;
        std::vector<int64_t> expected;
        std::string message;
    };

    auto lt = cc->EvalUniversalBGVLessThan(lhs, rhs, lhsValues.size());

    std::vector<ComparisonCase> cases = {
        {lt, {1, 0, 0, 1}, "BFV p^3 EvalUniversalBGVLessThan failed"},
        {cc->EvalUniversalBGVGreaterThan(lhs, rhs, lhsValues.size()), {0, 0, 1, 0},
         "BFV p^3 EvalUniversalBGVGreaterThan failed"},
        {cc->EvalUniversalBGVEqual(lhs, rhs, lhsValues.size()), {0, 1, 0, 0},
         "BFV p^3 EvalUniversalBGVEqual failed"},
        {cc->EvalUniversalBGVNotEqual(lhs, rhs, lhsValues.size()), {1, 0, 1, 1},
         "BFV p^3 EvalUniversalBGVNotEqual failed"},
        {cc->EvalUniversalBGVLessThanOrEqual(lhs, rhs, lhsValues.size()), {1, 1, 0, 1},
         "BFV p^3 EvalUniversalBGVLessThanOrEqual failed"},
        {cc->EvalUniversalBGVGreaterThanOrEqual(lhs, rhs, lhsValues.size()), {0, 1, 1, 0},
         "BFV p^3 EvalUniversalBGVGreaterThanOrEqual failed"},
    };

    for (const auto& testCase : cases) {
        Plaintext result;
        cc->Decrypt(keys.secretKey, testCase.ciphertext, &result);
        result->SetLength(lhsValues.size());
        checkEquality(result->GetPackedValue(), testCase.expected, EPSILON, testCase.message);
    }

    auto payload = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext({5, 6, 7, 8}));
    auto bias    = cc->MakePackedPlaintext({1, 1, 1, 1});
    auto masked  = cc->EvalAdd(cc->EvalMult(lt, payload), bias);

    Plaintext maskedResult;
    cc->Decrypt(keys.secretKey, masked, &maskedResult);
    maskedResult->SetLength(lhsValues.size());
    checkEquality(maskedResult->GetPackedValue(), {6, 1, 1, 9}, EPSILON,
                  "BFV p^3 EvalUniversalBGVLessThan result did not compose with EvalMult/EvalAdd");
}

TEST(UTBFVRNS_UNIVERSAL_BGV, CubicPrimePowerBaseThirteenComparisonsComparePackedSlots) {
    setupSignals();

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(13 * 13 * 13);
    parameters.SetMultiplicativeDepth(80);
    parameters.SetRingDim(2);
    parameters.SetBatchSize(2);
    parameters.SetSecurityLevel(HEStd_NotSet);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto keys = cc->KeyGen();
    cc->EvalMultKeyGen(keys.secretKey);

    std::vector<int64_t> lhsValues = {0, 14};
    std::vector<int64_t> rhsValues = {1, 13};
    auto lhs                       = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(lhsValues));
    auto rhs                       = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(rhsValues));

    auto digits = cc->EvalUniversalBGVReduceDigits(lhs, lhsValues.size());
    ASSERT_EQ(digits.size(), 3);
    const std::vector<std::vector<int64_t>> expectedDigits = {
        {0, 1},
        {0, 1},
        {0, 0},
    };
    for (size_t i = 0; i < digits.size(); ++i) {
        Plaintext result;
        cc->Decrypt(keys.secretKey, digits[i], &result);
        result->SetLength(lhsValues.size());
        EXPECT_EQ(result->GetPackedValue(), expectedDigits[i])
            << "BFV 13^3 EvalUniversalBGVReduceDigits failed at digit " << i;
    }

    struct ComparisonCase {
        Ciphertext<DCRTPoly> ciphertext;
        std::vector<int64_t> expected;
        std::string message;
    };

    std::vector<ComparisonCase> cases = {
        {cc->EvalUniversalBGVLessThan(lhs, rhs, lhsValues.size()), {1, 0},
         "BFV 13^3 EvalUniversalBGVLessThan failed"},
        {cc->EvalUniversalBGVGreaterThan(lhs, rhs, lhsValues.size()), {0, 1},
         "BFV 13^3 EvalUniversalBGVGreaterThan failed"},
        {cc->EvalUniversalBGVEqual(lhs, rhs, lhsValues.size()), {0, 0},
         "BFV 13^3 EvalUniversalBGVEqual failed"},
    };

    for (const auto& testCase : cases) {
        Plaintext result;
        cc->Decrypt(keys.secretKey, testCase.ciphertext, &result);
        result->SetLength(lhsValues.size());
        checkEquality(result->GetPackedValue(), testCase.expected, EPSILON, testCase.message);
    }
}

TEST(UTBFVRNS_UNIVERSAL_BGV, QuarticSmallPrimeReduceAndComparePackedSlots) {
    setupSignals();

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(5 * 5 * 5 * 5);
    parameters.SetMultiplicativeDepth(100);
    parameters.SetRingDim(2);
    parameters.SetBatchSize(2);
    parameters.SetSecurityLevel(HEStd_NotSet);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto keys = cc->KeyGen();
    cc->EvalMultKeyGen(keys.secretKey);

    std::vector<int64_t> values = {361, 264};
    auto ciphertext             = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(values));
    auto digits                 = cc->EvalUniversalBGVReduceDigits(ciphertext, values.size());

    ASSERT_EQ(digits.size(), 4);
    const std::vector<std::vector<int64_t>> expectedDigits = {
        {1, -1},
        {2, -2},
        {-1, 1},
        {-2, 2},
    };
    for (size_t i = 0; i < digits.size(); ++i) {
        EXPECT_EQ(digits[i]->GetPlaintextSpace(), 5 * 5 * 5 * 5)
            << "BFV 5^4 public digit " << i << " did not keep the native plaintext space";
        Plaintext result;
        cc->Decrypt(keys.secretKey, digits[i], &result);
        result->SetLength(values.size());
        EXPECT_EQ(result->GetPackedValue(), expectedDigits[i])
            << "BFV 5^4 EvalUniversalBGVReduceDigits failed at digit " << i;
    }

    auto primeDigits = cc->EvalUniversalBGVReducePrimeDigits(ciphertext, values.size());
    ASSERT_EQ(primeDigits.size(), 4);
    for (size_t i = 0; i < primeDigits.size(); ++i) {
        EXPECT_EQ(primeDigits[i]->GetPlaintextSpace(), 5)
            << "BFV 5^4 strict prime digit " << i << " did not switch to Z_p";
    }
    auto primeDigitEquality = cc->EvalUniversalBGVDigitEqual(primeDigits, primeDigits, values.size());
    EXPECT_EQ(primeDigitEquality->GetPlaintextSpace(), 5);
    Plaintext primeDigitEqualityResult;
    cc->Decrypt(keys.secretKey, primeDigitEquality, &primeDigitEqualityResult);
    primeDigitEqualityResult->SetLength(values.size());
    checkEquality(primeDigitEqualityResult->GetPackedValue(), {1, 1}, EPSILON,
                  "BFV 5^4 strict Z_p digits did not compose with EvalUniversalBGVDigitEqual");

    std::vector<int64_t> lhsValues = {100, 364};
    std::vector<int64_t> rhsValues = {364, 100};
    auto lhs                       = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(lhsValues));
    auto rhs                       = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(rhsValues));

    auto lt = cc->EvalUniversalBGVLessThan(lhs, rhs, lhsValues.size());
    EXPECT_EQ(lt->GetPlaintextSpace(), 5 * 5 * 5 * 5);

    struct ComparisonCase {
        Ciphertext<DCRTPoly> ciphertext;
        std::vector<int64_t> expected;
        std::string message;
    };

    std::vector<ComparisonCase> cases = {
        {lt, {1, 0}, "BFV 5^4 EvalUniversalBGVLessThan failed"},
        {cc->EvalUniversalBGVGreaterThan(lhs, rhs, lhsValues.size()), {0, 1},
         "BFV 5^4 EvalUniversalBGVGreaterThan failed"},
        {cc->EvalUniversalBGVEqual(lhs, rhs, lhsValues.size()), {0, 0},
         "BFV 5^4 EvalUniversalBGVEqual failed"},
    };

    for (const auto& testCase : cases) {
        Plaintext result;
        cc->Decrypt(keys.secretKey, testCase.ciphertext, &result);
        result->SetLength(lhsValues.size());
        checkEquality(result->GetPackedValue(), testCase.expected, EPSILON, testCase.message);
    }

    auto payload = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext({77, 91}));
    auto bias    = cc->MakePackedPlaintext({3, 3});
    auto masked  = cc->EvalAdd(cc->EvalMult(lt, payload), bias);

    Plaintext maskedResult;
    cc->Decrypt(keys.secretKey, masked, &maskedResult);
    maskedResult->SetLength(lhsValues.size());
    checkEquality(maskedResult->GetPackedValue(), {80, 3}, EPSILON,
                  "BFV 5^4 EvalUniversalBGVLessThan result did not compose with EvalMult/EvalAdd");
}

TEST(UTBFVRNS_UNIVERSAL_BGV, DISABLED_CubicBaseSeventeenComparesAllPackedSlots) {
    setupSignals();

    const uint32_t ringDim = 8;
    const uint32_t slots   = ringDim;
    const uint64_t base    = 17;
    const uint64_t modulus = base * base * base;

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(modulus);
    parameters.SetMultiplicativeDepth(100);
    parameters.SetRingDim(ringDim);
    parameters.SetBatchSize(slots);
    parameters.SetSecurityLevel(HEStd_NotSet);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto keys = cc->KeyGen();
    cc->EvalMultKeyGen(keys.secretKey);

    auto values = MakeCubicValues(slots, base);
    auto ciphertext = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(values));
    auto digits = cc->EvalUniversalBGVReduceDigits(ciphertext, slots);
    auto expectedDigits = MakeCubicDigits(slots, base);

    ASSERT_EQ(digits.size(), 3);
    for (size_t i = 0; i < digits.size(); ++i) {
        Plaintext result;
        cc->Decrypt(keys.secretKey, digits[i], &result);
        result->SetLength(slots);
        EXPECT_EQ(result->GetPackedValue(), expectedDigits[i])
            << "BFV 17^3 EvalUniversalBGVReduceDigits failed at digit " << i;
    }

    auto lhsValues = values;
    auto rhsValues = MakeShiftedComparisonValues(lhsValues, modulus, 1);
    auto lhs = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(lhsValues));
    auto rhs = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(rhsValues));

    struct ComparisonCase {
        Ciphertext<DCRTPoly> ciphertext;
        std::vector<int64_t> expected;
        std::string message;
    };

    std::vector<ComparisonCase> cases = {
        {cc->EvalUniversalBGVLessThan(lhs, rhs, slots), ExpectedComparison(lhsValues, rhsValues, "lt"),
         "BFV 17^3 EvalUniversalBGVLessThan failed across all packed slots"},
        {cc->EvalUniversalBGVGreaterThan(lhs, rhs, slots), ExpectedComparison(lhsValues, rhsValues, "gt"),
         "BFV 17^3 EvalUniversalBGVGreaterThan failed across all packed slots"},
        {cc->EvalUniversalBGVEqual(lhs, rhs, slots), ExpectedComparison(lhsValues, rhsValues, "eq"),
         "BFV 17^3 EvalUniversalBGVEqual failed across all packed slots"},
    };

    for (const auto& testCase : cases) {
        Plaintext result;
        cc->Decrypt(keys.secretKey, testCase.ciphertext, &result);
        result->SetLength(slots);
        checkEquality(result->GetPackedValue(), testCase.expected, EPSILON, testCase.message);
    }
}

TEST(UTBFVRNS_UNIVERSAL_BGV, DISABLED_QuarticBaseSeventeenComparesAllPackedSlots) {
    setupSignals();

    const uint32_t ringDim = 8;
    const uint32_t slots   = ringDim;
    const uint64_t base    = 17;
    const uint64_t modulus = base * base * base * base;

    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(modulus);
    parameters.SetMultiplicativeDepth(100);
    parameters.SetRingDim(ringDim);
    parameters.SetBatchSize(slots);
    parameters.SetSecurityLevel(HEStd_NotSet);

    auto cc = GenCryptoContext(parameters);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);

    auto keys = cc->KeyGen();
    cc->EvalMultKeyGen(keys.secretKey);

    auto values = MakeQuarticValues(slots, base);
    auto ciphertext = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(values));
    auto digits = cc->EvalUniversalBGVReduceDigits(ciphertext, slots);
    auto expectedDigits = MakeQuarticDigits(slots, base);

    ASSERT_EQ(digits.size(), 4);
    for (size_t i = 0; i < digits.size(); ++i) {
        Plaintext result;
        cc->Decrypt(keys.secretKey, digits[i], &result);
        result->SetLength(slots);
        EXPECT_EQ(result->GetPackedValue(), expectedDigits[i])
            << "BFV 17^4 EvalUniversalBGVReduceDigits failed at digit " << i;
    }

    auto lhsValues = values;
    auto rhsValues = MakeShiftedComparisonValues(lhsValues, modulus, 1);
    auto lhs = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(lhsValues));
    auto rhs = cc->Encrypt(keys.publicKey, cc->MakePackedPlaintext(rhsValues));

    Plaintext result;
    cc->Decrypt(keys.secretKey, cc->EvalUniversalBGVLessThan(lhs, rhs, slots), &result);
    result->SetLength(slots);
    checkEquality(result->GetPackedValue(), ExpectedComparison(lhsValues, rhsValues, "lt"), EPSILON,
                  "BFV 17^4 EvalUniversalBGVLessThan failed across all packed slots");
}
