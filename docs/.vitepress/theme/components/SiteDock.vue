<script setup lang="ts">
import { computed } from 'vue'
import { useData, useRoute, withBase } from 'vitepress'

const { isDark, frontmatter } = useData()
const route = useRoute()

const home = computed(() => frontmatter.value.layout === 'home')
const shots = computed(() => route.path.startsWith('/screenshots'))
const log = computed(() => route.path.startsWith('/reference/changelog'))
const docs = computed(() => !home.value && !shots.value && !log.value)

function press(selector: string) {
  document.querySelector<HTMLElement>(selector)?.click()
}
</script>

<template>
  <nav class="dock" aria-label="Main">
    <a class="dock-logo" :href="withBase('/')" aria-label="GateKeeper"></a>
    <a class="dock-link" :class="{ on: home }" :href="withBase('/')">Home</a>
    <a class="dock-link" :class="{ on: docs, wide: !home }" :href="withBase('/getting-started/installation')">Docs</a>
    <button v-if="!home" type="button" class="dock-link narrow" :class="{ on: docs }" @click="press('.VPLocalNav .menu')">Menu</button>
    <a class="dock-link wide" :class="{ on: shots }" :href="withBase('/screenshots')">Screenshots</a>
    <a class="dock-link wide" :class="{ on: log }" :href="withBase('/reference/changelog')">Changelog</a>
    <span class="dock-sep"></span>
    <button type="button" class="dock-link" @click="press('.VPNavBarSearch button')">Search</button>
    <a class="dock-link wide" href="https://github.com/chr0nzz/gatekeeper" target="_blank" rel="noopener">GitHub</a>
    <button type="button" class="dock-link" aria-label="Switch between light and dark" @click="isDark = !isDark"><span class="light-only">Dark</span><span class="dark-only">Light</span></button>
  </nav>
</template>
