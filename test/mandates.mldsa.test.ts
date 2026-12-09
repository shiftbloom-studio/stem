// The whole mandates suite once more, with stem signing the root mandates with ML-DSA-65.
process.env.STEM_TEST_SIGNING_ALG = "ML-DSA-65";
await import("./mandates.test");
export {};
