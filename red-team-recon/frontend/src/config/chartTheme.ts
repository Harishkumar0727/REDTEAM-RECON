import type { EChartsOption } from 'echarts';

export const CHART_COLORS = {
  textPrimary: '#FFFFFF',
  textSecondary: '#A3A3A3',
  textMuted: '#858585',
  border: '#2C2C30',
  borderSubtle: '#1E1E22',
  panel: '#151515',
  elevated: '#1C1C1C',
  primary: '#FF2E2E',
  primaryBright: '#FF5252',
  primaryLight: '#FF7070',
  neutralSilver: '#E5E7EB',
  neutralSlate: '#858585',
  neutralCharcoal: '#404040',
  critical: '#EF4444',
  high: '#F97316',
  medium: '#F59E0B',
  low: '#858585',
  unknown: '#6B7280',
  passed: '#22C55E',
} as const;

export const CHART_TOOLTIP_BASE: EChartsOption['tooltip'] = {
  backgroundColor: 'rgba(18, 18, 22, 0.96)',
  borderColor: '#3B181C',
  borderWidth: 1,
  padding: [10, 14],
  extraCssText: 'box-shadow: 0 12px 32px rgba(0, 0, 0, 0.65); backdrop-filter: blur(8px);',
  textStyle: {
    color: '#FFFFFF',
    fontSize: 13,
    fontFamily: 'Inter, system-ui, sans-serif',
  },
};

export const CHART_LEGEND_BASE = {
  textStyle: {
    color: '#A3A3A3',
    fontSize: 13,
    fontFamily: 'Inter, system-ui, sans-serif',
  },
  itemWidth: 12,
  itemHeight: 12,
  itemGap: 16,
};

export const CHART_AXIS_LABEL_BASE = {
  color: '#A3A3A3',
  fontSize: 12,
  fontFamily: 'Inter, system-ui, sans-serif',
};

export const CHART_SPLIT_LINE = {
  lineStyle: {
    color: '#1E1E22',
    type: 'dashed' as const,
  },
};
