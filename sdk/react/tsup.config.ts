import { defineConfig } from 'tsup';

export default defineConfig({
  entry: ['src/index.ts'],
  format: ['esm', 'cjs'],
  target: 'es2022',
  platform: 'browser',
  dts: { resolve: ['@cb-sigma/wetsign'] },
  clean: true,
  sourcemap: false,
  // Every file this package ships is a client module (hooks, event handlers, custom elements).
  banner: { js: '"use client";' },
  external: ['react', 'react-dom', '@cb-sigma/wetsign'],
});
