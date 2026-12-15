import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react()],
  // Only needed while the wetsign packages are linked from this repository (file:../../sdk/react has its own
  // copy of React for its tests): use the app's React everywhere. Not needed once they come from npm.
  resolve: { dedupe: ['react', 'react-dom'] },
});
