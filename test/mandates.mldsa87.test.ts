// The whole mandates suite once more, with stem signing the root mandates with ML-DSA-87.
process.env.STEM_TEST_SIGNING_ALG = "ML-DSA-87";
await import("./mandates.test");
export {};
