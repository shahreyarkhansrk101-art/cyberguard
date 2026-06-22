/** @type {import('tailwindcss').Config} */
module.exports = {
  darkMode: ['class'],
  content: ['./src/**/*.{js,ts,jsx,tsx,mdx}'],
  theme: {
    extend: {
      colors: {
        bg:      'rgb(var(--bg) / <alpha-value>)',
        panel:   'rgb(var(--panel) / <alpha-value>)',
        panel2:  'rgb(var(--panel2) / <alpha-value>)',
        border:  'rgb(var(--border) / <alpha-value>)',
        border2: 'rgb(var(--border2) / <alpha-value>)',
        accent:  'rgb(var(--accent) / <alpha-value>)',
        purple:  'rgb(var(--purple) / <alpha-value>)',
        green:   'rgb(var(--green) / <alpha-value>)',
        yellow:  'rgb(var(--yellow) / <alpha-value>)',
        red:     'rgb(var(--red) / <alpha-value>)',
        pink:    'rgb(var(--pink) / <alpha-value>)',
        muted:   'rgb(var(--muted) / <alpha-value>)',
        muted2:  'rgb(var(--muted2) / <alpha-value>)',
        text:    'rgb(var(--text) / <alpha-value>)',
      },
      fontFamily: {
        mono: ['JetBrains Mono', 'Courier New', 'monospace'],
      },
      borderRadius: { lg:'10px', md:'8px', sm:'6px' },
      animation: {
        'pulse-slow': 'pulse 3s cubic-bezier(0.4,0,0.6,1) infinite',
        'fade-in':    'fadeIn 0.2s ease-in-out',
        'slide-up':   'slideUp 0.3s ease-out',
      },
      keyframes: {
        fadeIn:  { '0%':{opacity:'0'}, '100%':{opacity:'1'} },
        slideUp: { '0%':{transform:'translateY(10px)',opacity:'0'}, '100%':{transform:'translateY(0)',opacity:'1'} },
      },
    },
  },
  plugins: [],
}
