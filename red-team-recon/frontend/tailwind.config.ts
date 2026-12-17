import type { Config } from 'tailwindcss';

const config: Config = {
  darkMode: ['class'],
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        canvas: '#090909',
        sidebar: '#111111',
        panel: '#151515',
        elevated: '#1C1C1C',
        hover: '#242424',
        selected: '#2D0E10',
        border: '#2C2C30',
        borderSubtle: '#1E1E22',
        textPrimary: '#FFFFFF',
        textSecondary: '#A3A3A3',
        textMuted: '#858585',
        brand: '#FF2E2E',
        brandHover: '#FF5252',
        brandActive: '#D91E1E',
        brandLight: '#FF7070',
        brandMuted: '#240B0D',
        severity: {
          critical: '#EF4444',
          high: '#F97316',
          medium: '#F59E0B',
          low: '#858585',
          info: '#A3A3A3',
          unknown: '#6B7280',
          passed: '#22C55E',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'Segoe UI', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
      borderRadius: {
        sm: '6px',
        md: '8px',
        lg: '10px',
        xl: '12px',
      },
    },
  },
  plugins: [],
};

export default config;
