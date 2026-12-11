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
        selected: '#361010',
        border: '#303030',
        borderSubtle: '#242424',
        textPrimary: '#F5F5F5',
        textSecondary: '#A3A3A3',
        textMuted: '#858585',
        brand: '#DC2626',
        brandHover: '#EF4444',
        brandActive: '#B91C1C',
        brandLight: '#FF6666',
        brandMuted: '#361010',
        severity: {
          critical: '#DC2626',
          high: '#EF4444',
          medium: '#F59E0B',
          low: '#858585',
          info: '#A3A3A3',
          unknown: '#737373',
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
