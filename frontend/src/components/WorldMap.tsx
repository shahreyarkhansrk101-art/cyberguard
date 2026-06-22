// src/components/WorldMap.tsx
'use client'

export interface MapPoint {
  id: string
  lat: number
  lng: number
  label: string
  color?: string
}

/**
 * Lightweight world map for plotting geo points (no mapbox/leaflet — keeps
 * the dependency footprint small). Uses a simple equirectangular
 * projection: x = (lng + 180) / 360 * width, y = (90 - lat) / 180 * height.
 * The landmass outline is a coarse simplified path — good enough for
 * "which region is this in" at a glance, not survey-grade cartography.
 */

const WIDTH = 1000
const HEIGHT = 500

function project(lat: number, lng: number) {
  const x = ((lng + 180) / 360) * WIDTH
  const y = ((90 - lat) / 180) * HEIGHT
  return { x, y }
}

// Coarse continental silhouette, simplified to keep the SVG payload small.
const LANDMASS_PATH = `
M 120,150 L 180,120 L 260,130 L 300,160 L 290,210 L 250,240 L 200,260 L 160,230 L 130,200 Z
M 230,260 L 270,250 L 310,280 L 330,340 L 300,420 L 260,440 L 230,400 L 220,320 Z
M 440,110 L 520,90 L 600,100 L 650,130 L 630,170 L 560,160 L 480,150 Z
M 460,160 L 560,170 L 620,200 L 640,260 L 600,300 L 540,290 L 480,250 L 450,200 Z
M 480,300 L 560,300 L 600,360 L 580,420 L 530,440 L 490,400 L 470,350 Z
M 600,130 L 700,110 L 800,130 L 850,160 L 820,200 L 740,210 L 660,190 Z
M 680,210 L 800,210 L 880,250 L 900,310 L 850,350 L 760,340 L 700,290 Z
M 800,330 L 870,340 L 900,380 L 870,410 L 820,400 Z
`.trim()

export function WorldMap({
  points,
  height = 420,
  onPointClick,
}: {
  points: MapPoint[]
  height?: number
  onPointClick?: (p: MapPoint) => void
}) {
  return (
    <div className="relative w-full overflow-hidden rounded-lg border border-border bg-bg" style={{ height }}>
      <svg
        viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
        preserveAspectRatio="xMidYMid meet"
        className="w-full h-full"
      >
        {/* grid lines (lat/lng reference, like a real recon map chrome) */}
        {[0,1,2,3,4,5,6,7,8].map(i => (
          <line key={`v${i}`} x1={(i/8)*WIDTH} y1={0} x2={(i/8)*WIDTH} y2={HEIGHT}
            stroke="rgb(var(--border))" strokeWidth={1} opacity={0.4} />
        ))}
        {[0,1,2,3,4].map(i => (
          <line key={`h${i}`} x1={0} y1={(i/4)*HEIGHT} x2={WIDTH} y2={(i/4)*HEIGHT}
            stroke="rgb(var(--border))" strokeWidth={1} opacity={0.4} />
        ))}

        {/* landmass silhouette */}
        <path d={LANDMASS_PATH} fill="rgb(var(--panel2))" stroke="rgb(var(--border2))" strokeWidth={1.5} />

        {/* points */}
        {points.map((p) => {
          const { x, y } = project(p.lat, p.lng)
          const color = p.color || '#00d4ff'
          return (
            <g
              key={p.id}
              transform={`translate(${x},${y})`}
              className={onPointClick ? 'cursor-pointer' : ''}
              onClick={() => onPointClick?.(p)}
            >
              <circle r={7} fill={color} opacity={0.18}>
                <animate attributeName="r" values="7;14;7" dur="2.2s" repeatCount="indefinite" />
                <animate attributeName="opacity" values="0.25;0;0.25" dur="2.2s" repeatCount="indefinite" />
              </circle>
              <circle r={3} fill={color} stroke="rgb(var(--bg))" strokeWidth={1}>
                <title>{p.label}</title>
              </circle>
            </g>
          )
        })}
      </svg>

      {points.length === 0 && (
        <div className="absolute inset-0 flex items-center justify-center text-muted text-sm pointer-events-none">
          No geolocated results to plot
        </div>
      )}
    </div>
  )
}
