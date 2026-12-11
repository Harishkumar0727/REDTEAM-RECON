import React, { useEffect, useRef } from 'react';
import * as echarts from 'echarts';
import type { EChartsOption } from 'echarts';
import { cn } from '@/utils/formatters';

export function EChartBox({
  option,
  height = 300,
  onChartClick,
  className,
}: {
  option: EChartsOption;
  height?: number;
  onChartClick?: (params: { name?: string; seriesName?: string; value?: unknown }) => void;
  className?: string;
}) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const instanceRef = useRef<echarts.ECharts | null>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const chart = echarts.init(el, undefined, { renderer: 'canvas' });
    instanceRef.current = chart;

    const ro = new ResizeObserver(() => {
      chart.resize();
    });
    ro.observe(el);

    return () => {
      ro.disconnect();
      chart.dispose();
      instanceRef.current = null;
    };
  }, []);

  useEffect(() => {
    const chart = instanceRef.current;
    if (!chart) return;
    chart.setOption(option, { notMerge: true });
  }, [option]);

  useEffect(() => {
    const chart = instanceRef.current;
    if (!chart || !onChartClick) return;
    const handler = (params: unknown) => {
      const p = params as { name?: string; seriesName?: string; value?: unknown };
      onChartClick(p);
    };
    chart.on('click', handler);
    return () => {
      chart.off('click', handler);
    };
  }, [onChartClick]);

  return <div ref={containerRef} style={{ height }} className={cn('w-full', className)} />;
}

export function ChartPanel({
  title,
  subtitle,
  rightSlot,
  children,
  className,
}: {
  title: string;
  subtitle?: string;
  rightSlot?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <section
      className={cn(
        'flex flex-col rounded-[10px] border border-[#303030] bg-[#151515] p-5',
        className,
      )}
    >
      <div className="mb-4 flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 className="text-[17px] font-semibold leading-snug text-[#F5F5F5]">{title}</h3>
          {subtitle && <p className="mt-0.5 text-[13px] text-[#858585]">{subtitle}</p>}
        </div>
        {rightSlot}
      </div>
      <div className="flex-1">{children}</div>
    </section>
  );
}
