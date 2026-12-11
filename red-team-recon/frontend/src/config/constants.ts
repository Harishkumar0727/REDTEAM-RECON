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
  { label: 'Low', min: 0, max: 39, color: '#858585' },
  { label: 'Medium', min: 40, max: 69, color: '#F59E0B' },
  { label: 'High', min: 70, max: 84, color: '#EF4444' },
  { label: 'Critical', min: 85, max: 100, color: '#DC2626' },
] as const;

export const DESIGN_TOKENS = {
  colors: {
    canvas: '#090909',
    sidebar: '#111111',
    panel: '#151515',
    elevated: '#1C1C1C',
    hover: '#242424',
    selected: '#361010',
    border: '#303030',
    borderSubtle: '#242424',
    borderActive: '#DC2626',
    textPrimary: '#F5F5F5',
    textSecondary: '#A3A3A3',
    textMuted: '#858585',
    brand: '#DC2626',
    brandHover: '#EF4444',
    brandActive: '#B91C1C',
    brandLight: '#FF6666',
    brandMuted: '#361010',
    severity: {
      CRITICAL: '#DC2626',
      HIGH: '#EF4444',
      MEDIUM: '#F59E0B',
      LOW: '#858585',
      INFO: '#A3A3A3',
      UNKNOWN: '#737373',
      PASSED: '#22C55E',
    },
  },
} as const;
