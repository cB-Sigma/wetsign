import { defineConfig } from 'vitest/config';

// REACT_DIR (set by scripts/test-react18.mjs) points at a node_modules folder holding another React major.
const reactDir = (globalThis as { process?: { env: Record<string, string | undefined> } }).process?.env.REACT_DIR;

export default defineConfig({
  resolve: reactDir
    ? {
        alias: [
          { find: /^react$/, replacement: `${reactDir}/react/index.js` },
          { find: /^react\/(.*)$/, replacement: `${reactDir}/react/$1.js` },
          { find: /^react-dom$/, replacement: `${reactDir}/react-dom/index.js` },
          { find: /^react-dom\/(.*)$/, replacement: `${reactDir}/react-dom/$1.js` },
          { find: /^@testing-library\/react$/, replacement: `${reactDir}/@testing-library/react/dist/index.js` },
        ],
      }
    : undefined,
  test: {
    environment: 'happy-dom',
    include: ['test/**/*.test.{ts,tsx}'],
  },
});
