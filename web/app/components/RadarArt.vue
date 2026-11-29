<template>
  <svg class="hero-ornament hero-orbit" viewBox="0 0 370 325" aria-hidden="true" focusable="false">
    <defs>
      <radialGradient id="radar-halo"><stop stop-color="currentColor" stop-opacity=".19"/><stop offset="1" stop-color="currentColor" stop-opacity="0"/></radialGradient>
      <pattern id="radar-grid" width="18" height="18" patternUnits="userSpaceOnUse"><path d="M18 0H0v18" fill="none" stroke="currentColor" stroke-opacity=".08"/></pattern>
      <linearGradient id="radar-scan" x1="0" y1="1" x2="1" y2="0"><stop stop-color="currentColor" stop-opacity="0"/><stop offset="1" stop-color="currentColor" stop-opacity=".18"/></linearGradient>
    </defs>
    <circle cx="207" cy="148" r="154" fill="url(#radar-halo)"/>
    <path d="M20 15h340v275H20z" fill="url(#radar-grid)"/>
    <g transform="translate(207 148)" fill="none" stroke="currentColor">
      <circle r="123" stroke-opacity=".17"/>
      <circle r="111" stroke-opacity=".28" stroke-dasharray="1.7 5.7"/>
      <circle r="92" stroke-opacity=".27"/>
      <circle r="62" stroke-opacity=".30"/>
      <circle r="31" stroke-opacity=".30"/>
      <path d="M0-123v246m-123-123h246m-86-86L86 86M86-86-86 86" stroke-opacity=".22" stroke-dasharray="3 5"/>
      <path d="M0 0v-92a92 92 0 0 1 92 92Z" stroke="none" fill="url(#radar-scan)"/>
      <path d="M-111 0a111 111 0 0 1 40-85m179 111a111 111 0 0 1-126 83" stroke-opacity=".9" stroke-width="1.2"/>
      <path d="M-128-9v-15h15m241 33v15h-15M-9 128h-15v-15M9-128h15v15" stroke-opacity=".5"/>
      <path d="m-73 54 73-54 55 31 14-69" stroke-opacity=".54" stroke-dasharray="3 3"/>
      <circle r="5" fill="currentColor" stroke="none"/><circle r="11" stroke-opacity=".54"/>
      <g class="radar-ping" transform-origin="69px -38px"><circle cx="69" cy="-38" r="10" stroke-opacity=".45"/><circle cx="69" cy="-38" r="4" fill="currentColor" stroke="none"/></g>
      <circle cx="-73" cy="54" r="4" fill="currentColor" stroke="none" opacity=".72"/>
      <circle cx="55" cy="31" r="3.2" fill="currentColor" stroke="none" opacity=".9"/>
    </g>
    <g fill="none" stroke="currentColor" stroke-opacity=".44" stroke-width="1">
      <path d="M42 45v-7l6 7v-7m251 6h12m4 0h5m3 0h2m-17 226h8m4 0h13" />
    </g>
    <path d="M37 53h18m-9-9v18m278 154h18m-9-9v18" stroke="currentColor" stroke-opacity=".38"/>
  </svg>
</template>
