import { Layers, Monitor, Package, Router, Server, ShieldAlert, ShieldCheck, Terminal } from 'lucide-react';

export function GraphLegend({ compact = false }: { compact?: boolean }) {
  const items = [
    { label: 'Network Segment', icon: Layers, color: '#FFFFFF' },
    { label: 'Workstation', icon: Monitor, color: '#A3A3A3' },
    { label: 'Server', icon: Server, color: '#E5E7EB' },
    { label: 'Network Device', icon: Router, color: '#A3A3A3' },
    { label: 'Software Product', icon: Package, color: '#858585' },
    { label: 'Service', icon: Terminal, color: '#FF2E2E' },
    { label: 'Vulnerability', icon: ShieldAlert, color: '#EF4444' },
    { label: 'Config Check', icon: ShieldCheck, color: '#F59E0B' },
  ];

  return (
    <div className="flex flex-wrap items-center gap-x-5 gap-y-2 rounded-[10px] border border-[#2C2C30] bg-gradient-to-r from-[#141417] to-[#111114] px-4 py-3 text-[13px] text-[#A3A3A3] shadow-[inset_0_1px_0_rgba(255,255,255,0.04)]">
      <span className="font-semibold text-[#FFFFFF]">Legend:</span>
      {(compact ? items.slice(0, 4) : items).map((item) => {
        const Icon = item.icon;
        return (
          <span key={item.label} className="inline-flex items-center gap-2">
            <Icon className="h-4 w-4 shrink-0" style={{ color: item.color }} />
            <span>{item.label}</span>
          </span>
        );
      })}
      <span className="ml-auto text-[12px] text-[#858585]">
        Dashed = Segment membership · Animated = Active path / service · Drag nodes or click Auto-Align
      </span>
    </div>
  );
}
