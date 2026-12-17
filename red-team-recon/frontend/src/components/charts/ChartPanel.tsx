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

    const chart = echarts.init(el, undefined, {
      renderer: 'canvas',
      devicePixelRatio: typeof window !== 'undefined' ? Math.max(window.devicePixelRatio || 1, 2) : 2,
    });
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
        'flex flex-col rounded-[10px] border border-[#2C2C30] bg-gradient-to-b from-[#17171A] to-[#121215] p-5 shadow-[0_6px_24px_rgba(0,0,0,0.45),inset_0_1px_0_rgba(255,255,255,0.04)]',
        className,
      )}
    >
      <div className="mb-4 flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 className="text-[17px] font-semibold leading-snug text-[#FFFFFF]">{title}</h3>
          {subtitle && <p className="mt-0.5 text-[13px] text-[#858585]">{subtitle}</p>}
        </div>
        {rightSlot}
      </div>
      <div className="flex-1">{children}</div>
    </section>
  );
}
