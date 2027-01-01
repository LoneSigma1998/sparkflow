import type {ReactNode, SVGProps} from 'react';

type IconName = 'search' | 'workflow' | 'spark' | 'preview' | 'shield' | 'theme' | 'sun' | 'moon' | 'close' | 'play' | 'stop' | 'check' | 'warning' | 'download' | 'plus' | 'refresh' | 'terminal' | 'chevron';

export function Icon({name, size = 20, className, ...props}: SVGProps<SVGSVGElement> & {name: IconName; size?: number}) {
  const paths: Record<IconName, ReactNode> = {
    search: <><circle cx="8.5" cy="8.5" r="5.5"/><path d="m13 13 4 4"/></>,
    workflow: <><rect x="2.5" y="3" width="5" height="5" rx="1"/><rect x="12.5" y="12" width="5" height="5" rx="1"/><rect x="12.5" y="3" width="5" height="5" rx="1"/><path d="M7.5 5.5h5M5 8v4.5h10"/></>,
    spark: <><path d="m10 2 1.7 5.3L17 9l-5.3 1.7L10 16l-1.7-5.3L3 9l5.3-1.7L10 2Z"/><path d="m16.5 14 .6 1.9L19 16.5l-1.9.6L16.5 19l-.6-1.9-1.9-.6 1.9-.6.6-1.9Z"/></>,
    preview: <><rect x="2.5" y="3" width="15" height="14" rx="1.5"/><path d="M6 7h8M6 10h8M6 13h5"/></>,
    shield: <><path d="M10 2.5 17 5v4.6c0 4.3-2.9 6.9-7 8.1-4.1-1.2-7-3.8-7-8.1V5l7-2.5Z"/><path d="m7 10 2 2 4-4"/></>,
    theme: <><circle cx="10" cy="10" r="7.5"/><path d="M10 2.5v15M2.5 10h15M4.5 4.5l11 11M15.5 4.5l-11 11"/></>,
    sun: <><circle cx="10" cy="10" r="3.3"/><path d="M10 1.8v2M10 16.2v2M1.8 10h2M16.2 10h2M4.2 4.2l1.4 1.4M14.4 14.4l1.4 1.4M15.8 4.2l-1.4 1.4M5.6 14.4l-1.4 1.4"/></>,
    moon: <path d="M16.8 12.8A6.8 6.8 0 0 1 7.2 3.2a7 7 0 1 0 9.6 9.6Z"/>,
    close: <><path d="m4 4 12 12M16 4 4 16"/></>,
    play: <path d="m6.5 4.5 9 5.5-9 5.5v-11Z"/>,
    stop: <rect x="5" y="5" width="10" height="10" rx="1.5"/>,
    check: <path d="m4 10 4 4 8-8"/>,
    warning: <><path d="m10 2.7 7.3 13.1H2.7L10 2.7Z"/><path d="M10 7v4M10 13.5v.2"/></>,
    download: <><path d="M10 3v9M6.5 9.5 10 13l3.5-3.5M3.5 16.5h13"/></>,
    plus: <><path d="M10 3v14M3 10h14"/></>,
    refresh: <><path d="M16 7.5A6.5 6.5 0 1 0 16.3 13"/><path d="M16 3.5v4h-4"/></>,
    terminal: <><rect x="2.5" y="3" width="15" height="14" rx="1.5"/><path d="m5.5 8 2 2-2 2M9.5 12h4"/></>,
    chevron: <path d="m7 8 3 3 3-3"/>,
  };
  return <svg viewBox="0 0 20 20" width={size} height={size} fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className={className} {...props}>{paths[name]}</svg>;
}
