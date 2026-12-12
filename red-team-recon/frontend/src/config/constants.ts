export const APP_IDENTITY = {
  name: 'RED TEAM RECON',
  subtitle: 'INTERNAL ATTACK SURFACE INTELLIGENCE & RECONNAISSANCE PLATFORM',
  tagline: 'Discover. Map. Analyze. Prioritize.',
  demoBadge: 'Synthetic Endpoint Ingestion',
  organizationName: 'NEXORA TECHNOLOGIES',
} as const;

export const ENV_CONFIG = {
  apiBaseUrl:
    (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? 'http://127.0.0.1:8000/api/v1',
  pollingIntervalMs: 3000,
} as const;

export const RISK_WEIGHTS = {
  severity: 0.4,
  businessCriticality: 0.25,
  observedExposure: 0.2,
  threatContext: 0.15,
} as const;

export const PRIORITY_BANDS = [
  { label: 'Low', min: 0, max: 39, color: '#7C828E' },
  { label: 'Medium', min: 40, max: 69, color: '#F59E0B' },
  { label: 'High', min: 70, max: 84, color: '#F97316' },
  { label: 'Critical', min: 85, max: 100, color: '#EF4444' },
] as const;

export const DESIGN_TOKENS = {
  colors: {
    canvas: '#0B0B0C',
    sidebar: '#111214',
    panel: '#16171A',
    elevated: '#1D1F23',
    hover: '#26292E',
    selected: '#1F2610',
    border: '#2A2D33',
    borderSubtle: '#1E2024',
    borderActive: '#C6F432',
    textPrimary: '#FFFFFF',
    textSecondary: '#A6ACB8',
    textMuted: '#7C828E',
    brand: '#C6F432',
    brandHover: '#D5F75E',
    brandActive: '#A6D418',
    brandLight: '#D9F97A',
    brandMuted: '#1D240B',
    severity: {
      CRITICAL: '#EF4444',
      HIGH: '#F97316',
      MEDIUM: '#F59E0B',
      LOW: '#7C828E',
      INFO: '#A6ACB8',
      UNKNOWN: '#6B7280',
      PASSED: '#C6F432',
    },
  },
} as const;
