import { Layers, Monitor, Package, Router, Server, ShieldAlert, ShieldCheck, Terminal } from 'lucide-react';

export function GraphLegend({ compact = false }: { compact?: boolean }) {
  const items = [
    { label: 'Network Segment', icon: Layers, color: '#F5F5F5' },
    { label: 'Workstation', icon: Monitor, color: '#A3A3A3' },
    { label: 'Server', icon: Server, color: '#D4D4D4' },
    { label: 'Network Device', icon: Router, color: '#A3A3A3' },
    { label: 'Software Product', icon: Package, color: '#858585' },
    { label: 'Service', icon: Terminal, color: '#22C55E' },
    { label: 'Vulnerability', icon: ShieldAlert, color: '#DC2626' },
    { label: 'Config Check', icon: ShieldCheck, color: '#F59E0B' },
  ];

  return (
    <div className="flex flex-wrap items-center gap-x-5 gap-y-2 rounded-[10px] border border-[#303030] bg-[#111111] px-4 py-3 text-[13px] text-[#A3A3A3]">
      <span className="font-semibold text-[#F5F5F5]">Legend:</span>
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
        Dashed = Segment membership · Solid = Host / finding observation (Selected edges highlight red)
      </span>
    </div>
  );
}
