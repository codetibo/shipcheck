import tseslint from 'typescript-eslint';

/**
 * Deliberately narrow. This project has no lint history, so the config enforces
 * the two rules that would have caught the crash in P2-1 and leaves style
 * alone. Type-checked: a floating promise is a type-level question.
 */
export default [
  {
    ignores: ['dist/**', 'node_modules/**', 'web/**', 'tests/fixtures/**', 'scripts/**'],
  },
  {
    files: ['src/**/*.ts', 'tests/**/*.ts'],
    languageOptions: {
      parser: tseslint.parser,
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    plugins: { '@typescript-eslint': tseslint.plugin },
    rules: {
      '@typescript-eslint/no-floating-promises': 'error',
      '@typescript-eslint/no-misused-promises': 'error',
    },
  },
  {
    // `node:test` owns the promise returned by its own callbacks; awaiting it
    // would serialise the file. Everything else in tests stays checked.
    files: ['tests/**/*.ts'],
    rules: {
      '@typescript-eslint/no-floating-promises': [
        'error',
        {
          allowForKnownSafeCalls: [
            { from: 'package', package: 'node:test', name: ['test', 'describe', 'it', 'before', 'after'] },
          ],
        },
      ],
    },
  },
];
