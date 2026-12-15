import js from '@eslint/js';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  { ignores: ['dist/', 'node_modules/'] },
  js.configs.recommended,
  ...tseslint.configs.strict,
  {
    files: ['**/*.ts'],
    rules: {
      'no-restricted-syntax': [
        'error',
        { selector: "MemberExpression[property.name='innerHTML']", message: 'Never parse markup: set textContent.' },
        { selector: "MemberExpression[property.name='outerHTML']", message: 'Never parse markup: set textContent.' },
        { selector: "CallExpression[callee.property.name='insertAdjacentHTML']", message: 'Never parse markup.' },
      ],
      '@typescript-eslint/no-non-null-assertion': 'off',
    },
  },
  {
    // The Playwright script runs in Node; the callbacks it hands to page.evaluate run in the page.
    files: ['test/browser/**/*.cjs'],
    languageOptions: {
      sourceType: 'commonjs',
      globals: { require: 'readonly', process: 'readonly', __dirname: 'readonly', Buffer: 'readonly', console: 'readonly', setTimeout: 'readonly', window: 'readonly', document: 'readonly', navigator: 'readonly', customElements: 'readonly' },
    },
    rules: { '@typescript-eslint/no-require-imports': 'off' },
  },
  {
    files: ['build.mjs'],
    languageOptions: { globals: { process: 'readonly' } },
  },
);
