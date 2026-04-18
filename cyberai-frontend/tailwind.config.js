/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        'ink': '#020617',
        'deep': '#0f172a',
        'panel': '#1e293b',
        'border': '#334155',
        'cyber-lime': '#84cc16',
        'alert-red': '#ef4444',
        'nexus-blue': '#3b82f6',
        'text-main': '#e2e8f0',
        'text-dim': '#94a3b8'
      },
      fontFamily: {
        sans: ['Outfit', 'sans-serif'],
        mono: ['DM Mono', 'monospace'],
      }
    },
  },
  plugins: [],
}
