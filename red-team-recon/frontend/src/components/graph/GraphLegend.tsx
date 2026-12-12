import { Layers, Monitor, Package, Router, Server, ShieldAlert, ShieldCheck, Terminal } from 'lucide-react';

export function GraphLegend({ compact = false }: { compact?: boolean }) {
  const items = [
    { label: 'Network Segment', icon: Layers, color: '#FFFFFF' },
    { label: 'Workstation', icon: Monitor, color: '#A6ACB8' },
    { label: 'Server', icon: Server, color: '#E5E7EB' },
    { label: 'Network Device', icon: Router, color: '#A6ACB8' },
    { label: 'Software Product', icon: Package, color: '#7C828E' },
    { label: 'Service', icon: Terminal, color: '#C6F432' },
    { label: 'Vulnerability', icon: ShieldAlert, color: '#EF4444' },
    { label: 'Config Check', icon: ShieldCheck, color: '#F59E0B' },
  ];

  return (
    <div className="flex flex-wrap items-center gap-x-5 gap-y-2 rounded-[10px] border border-[#2A2D33] bg-[#111214] px-4 py-3 text-[13px] text-[#A6ACB8]">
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
      <span className="ml-auto text-[12px] text-[#7C828E]">
        Dashed = Segment membership · Solid = Host / finding observation (Selected edges highlight lime)
      </span>
    </div>
  );
}
