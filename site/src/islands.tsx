// Turns plain HTML into Liquid Glass islands. Every marked element already works without
// JavaScript (a link, a card, a list of panels); this only adds the glass on top.
//
//   <a data-glass="button" data-material="tinted" data-size="lg" data-class="bg-blue-600 text-white" href>…</a>
//   <span data-glass="badge">Beta</span>
//   <div data-glass="card" data-class="p-6">…any HTML…</div>
//   <div data-glass="tabs" data-label="Examples"><section data-tab="Zip">…</section>…</div>
import './glass.css'
import { createRoot } from 'react-dom/client'
import { useState } from 'react'
import { GlassBadge, GlassButton, GlassCard, GlassTabs } from '@/components/liquid-glass'

type Size = 'sm' | 'md' | 'lg' | 'xl'

function mount(el: HTMLElement, node: React.ReactNode) {
  const host = document.createElement(el.tagName === 'DIV' || el.tagName === 'SECTION' ? 'div' : 'span')
  host.className = 'glass-island'
  el.replaceWith(host)
  createRoot(host).render(node)
}

function button(a: HTMLAnchorElement) {
  const label = a.textContent?.trim() ?? ''
  const material = (a.dataset.material as 'clear' | 'tinted') ?? 'clear'
  mount(a,
    <GlassButton asChild material={material} size={(a.dataset.size as Size) ?? 'lg'} className={a.dataset.class ?? ''}>
      <a href={a.getAttribute('href') ?? '#'} hrefLang={a.hreflang || undefined}>{label}</a>
    </GlassButton>)
}

function card(el: HTMLElement) {
  const html = el.innerHTML
  // The element's own classes stay on the content (its type styles); glass-inner drops its box.
  mount(el,
    <GlassCard className={`h-full ${el.dataset.class ?? 'p-6'}`}>
      <div className={`${el.className} glass-inner`} dangerouslySetInnerHTML={{ __html: html }} />
    </GlassCard>)
}

function Tabs({ label, panels }: { label: string; panels: { name: string; html: string }[] }) {
  const [value, setValue] = useState(panels[0].name)
  const current = panels.find(p => p.name === value) ?? panels[0]
  return (
    <div className="glass-tabs">
      <GlassTabs aria-label={label} size="lg" value={value} onValueChange={setValue}
        options={panels.map(p => ({ value: p.name, label: p.name }))} />
      <div className="glass-tab-panel" dangerouslySetInnerHTML={{ __html: current.html }} />
    </div>
  )
}

function tabs(el: HTMLElement) {
  const panels = [...el.querySelectorAll<HTMLElement>(':scope > [data-tab]')].map(p => ({ name: p.dataset.tab!, html: p.innerHTML }))
  if (panels.length < 2) return
  mount(el, <Tabs label={el.dataset.label ?? ''} panels={panels} />)
}

function start() {
  document.querySelectorAll<HTMLAnchorElement>('a[data-glass="button"]').forEach(button)
  document.querySelectorAll<HTMLElement>('[data-glass="badge"]').forEach(el => mount(el, <GlassBadge>{el.textContent?.trim() ?? ''}</GlassBadge>))
  document.querySelectorAll<HTMLElement>('[data-glass="card"]').forEach(card)
  document.querySelectorAll<HTMLElement>('[data-glass="tabs"]').forEach(tabs)
  document.documentElement.classList.add('glass-ready')
}

// WebGL2 is what draws the glass: without it the plain page stays as it is.
if (document.createElement('canvas').getContext('webgl2')) {
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start)
  else start()
}
