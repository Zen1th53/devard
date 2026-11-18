import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
export default defineConfig({plugins:[react()],server:{
  fs:{deny:['.env','.env.*','*.{crt,pem,key}','**/.git/**','**/.local/**','**/.venv/**','**/.marshal/**']},
  proxy:{'/api':{target:'http://127.0.0.1:8000',changeOrigin:false}}
}});
