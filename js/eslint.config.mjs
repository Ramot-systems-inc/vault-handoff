import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
    { ignores: ["dist/", "node_modules/"] },
    js.configs.recommended,
    ...tseslint.configs.recommended,
    {
        files: ["**/*.ts"],
        rules: {
            "@typescript-eslint/no-unused-vars": [
                "error",
                { argsIgnorePattern: "^_", varsIgnorePattern: "^_" },
            ],
        },
    },
    {
        files: ["**/*.mjs"],
        languageOptions: {
            globals: {
                console: "readonly",
                process: "readonly",
                crypto: "readonly",
                setTimeout: "readonly",
                clearTimeout: "readonly",
                BroadcastChannel: "readonly",
                Response: "readonly",
                Request: "readonly",
                URL: "readonly",
                TextEncoder: "readonly",
                TextDecoder: "readonly",
                Buffer: "readonly",
            },
        },
    },
);
