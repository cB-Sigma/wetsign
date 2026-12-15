import js from '@eslint/js';
import reactHooks from 'eslint-plugin-react-hooks';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  { ignores: ['dist/', 'node_modules/'] },
  js.configs.recommended,
  ...tseslint.configs.strict,
  reactHooks.configs.flat.recommended,
  {
    files: ['**/*.ts', '**/*.tsx'],
    rules: {
      'no-restricted-syntax': [
        'error',
        { selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']", message: 'Never parse markup: render text.' },
        { selector: "MemberExpression[property.name='innerHTML']", message: 'Never parse markup: set textContent.' },
        { selector: "MemberExpression[property.name='outerHTML']", message: 'Never parse markup: set textContent.' },
        { selector: "CallExpression[callee.property.name='insertAdjacentHTML']", message: 'Never parse markup.' },
      ],
      '@typescript-eslint/no-non-null-assertion': 'off',
    },
  },
  {
    files: ['scripts/**/*.mjs'],
    languageOptions: { globals: { process: 'readonly', console: 'readonly' } },
  },
);
