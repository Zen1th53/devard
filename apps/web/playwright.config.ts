import {defineConfig} from '@playwright/test';
export default defineConfig({testDir:'../../tests/e2e',workers:1,use:{baseURL:'http://127.0.0.1:5173',headless:true,trace:'retain-on-failure'},outputDir:'../../.local/e2e-results',reporter:'list'});
