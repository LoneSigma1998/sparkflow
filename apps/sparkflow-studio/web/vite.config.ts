import {defineConfig, type Plugin} from 'vite';
import react from '@vitejs/plugin-react';
import {readFileSync, writeFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {join} from 'node:path';

const stripMonacoPreload: Plugin = {
  name: 'strip-monaco-preload',
  apply: 'build',
  closeBundle() {
    const dist = fileURLToPath(new URL('./dist', import.meta.url));
    const index = join(dist, 'index.html');
    const html = readFileSync(index, 'utf8').replace(/<link[^>]+(?:href|src)=["'][^"']*monaco[^"']*["'][^>]*>\s*/gi, '');
    writeFileSync(index, html);
  },
};

export default defineConfig({
  plugins: [react(), stripMonacoPreload],
  build: {
    target: 'es2022',
    sourcemap: false,
    modulePreload: {
      resolveDependencies: (_filename, dependencies) => dependencies.filter((dependency) => !/monaco/i.test(dependency)),
    },
    rollupOptions: {
      output: {
        manualChunks: {
          xyflow: ['@xyflow/react'],
          monaco: ['@monaco-editor/react', 'monaco-editor'],
        },
      },
    },
  },
});
