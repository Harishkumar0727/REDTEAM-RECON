import type { EChartsOption } from 'echarts';

export const CHART_COLORS = {
  textPrimary: '#F5F5F5',
  textSecondary: '#A3A3A3',
  textMuted: '#858585',
  border: '#303030',
  borderSubtle: '#242424',
  panel: '#151515',
  elevated: '#1C1C1C',
  primary: '#DC2626',
  primaryBright: '#EF4444',
  primaryLight: '#FF6666',
  neutralSilver: '#D4D4D4',
  neutralSlate: '#737373',
  neutralCharcoal: '#525252',
  critical: '#B91C1C',
  high: '#EF4444',
  medium: '#F59E0B',
  low: '#858585',
  unknown: '#737373',
  passed: '#22C55E',
} as const;

export const CHART_TOOLTIP_BASE: EChartsOption['tooltip'] = {
  backgroundColor: '#1C1C1C',
  borderColor: '#303030',
  borderWidth: 1,
  padding: [10, 14],
  textStyle: {
    color: '#F5F5F5',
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
    color: '#242424',
    type: 'dashed' as const,
  },
};
