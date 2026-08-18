/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        'ink': '#0a0e1a',
        'deep': '#0d1b2a',
        'panel': '#0d1b2a',
        'border': '#1a2d45',
        'cyber-lime': '#00f0c8',
        'alert-red': '#ff2255',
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
