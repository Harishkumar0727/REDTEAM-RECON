import type { Config } from 'tailwindcss';

const config: Config = {
  darkMode: ['class'],
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        canvas: '#0B0B0C',
        sidebar: '#111214',
        panel: '#16171A',
        elevated: '#1D1F23',
        hover: '#26292E',
        selected: '#1F2610',
        border: '#2A2D33',
        borderSubtle: '#1E2024',
        textPrimary: '#FFFFFF',
        textSecondary: '#A6ACB8',
        textMuted: '#7C828E',
        brand: '#C6F432',
        brandHover: '#D5F75E',
        brandActive: '#A6D418',
        brandLight: '#D9F97A',
        brandMuted: '#1D240B',
        severity: {
          critical: '#EF4444',
          high: '#F97316',
          medium: '#F59E0B',
          low: '#7C828E',
          info: '#A6ACB8',
          unknown: '#6B7280',
          passed: '#C6F432',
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
