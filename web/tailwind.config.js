/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        obsidian: '#0b0e14',
        panel: '#111622',
        card: '#161c2c',
        borderSubtle: '#232c42',
        accent: '#4f8cff',
        accentHover: '#669bff',
      },
    },
  },
  plugins: [],
};
