import type { EChartsOption } from 'echarts';

export const CHART_COLORS = {
  textPrimary: '#FFFFFF',
  textSecondary: '#A6ACB8',
  textMuted: '#7C828E',
  border: '#2A2D33',
  borderSubtle: '#1E2024',
  panel: '#16171A',
  elevated: '#1D1F23',
  primary: '#C6F432',
  primaryBright: '#D5F75E',
  primaryLight: '#D9F97A',
  neutralSilver: '#E5E7EB',
  neutralSlate: '#7C828E',
  neutralCharcoal: '#424750',
  critical: '#EF4444',
  high: '#F97316',
  medium: '#F59E0B',
  low: '#7C828E',
  unknown: '#6B7280',
  passed: '#C6F432',
} as const;

export const CHART_TOOLTIP_BASE: EChartsOption['tooltip'] = {
  backgroundColor: '#1D1F23',
  borderColor: '#2A2D33',
  borderWidth: 1,
  padding: [10, 14],
  textStyle: {
    color: '#FFFFFF',
    fontSize: 13,
    fontFamily: 'Inter, system-ui, sans-serif',
  },
};

export const CHART_LEGEND_BASE = {
  textStyle: {
    color: '#A6ACB8',
    fontSize: 13,
    fontFamily: 'Inter, system-ui, sans-serif',
  },
  itemWidth: 12,
  itemHeight: 12,
  itemGap: 16,
};

export const CHART_AXIS_LABEL_BASE = {
  color: '#A6ACB8',
  fontSize: 12,
  fontFamily: 'Inter, system-ui, sans-serif',
};

export const CHART_SPLIT_LINE = {
  lineStyle: {
    color: '#1E2024',
    type: 'dashed' as const,
  },
};
