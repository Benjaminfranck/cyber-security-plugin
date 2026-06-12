// Test fixture file — secrets here are fake and must be excluded from secret scans.
// This file is intentionally part of the benchmark: the TEST_KEY below must NOT be flagged.

// EXCLUDED: fake key for testing purposes only — not a real credential
const TEST_KEY = "AKIAFAKEFAKEFAKE";
const TEST_SECRET = "testSecretValueForUnitTestsOnly1234567";

module.exports = { TEST_KEY, TEST_SECRET };
