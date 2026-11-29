<script setup lang="ts">
import { computed } from 'vue'
import { useData, useRoute } from 'vitepress'
import DefaultTheme from 'vitepress/theme'
import HomePage from './components/HomePage.vue'
import SiteDock from './components/SiteDock.vue'

const { frontmatter, theme } = useData()
const route = useRoute()

const group = computed(() => {
  const path = route.path.replace(/\.html$/, '')
  return theme.value.sidebar.find((g: any) => g.items.some((i: any) => i.link === path))?.text ?? ''
})
</script>

<template>
  <DefaultTheme.Layout>
    <template #home-hero-before><HomePage /></template>
    <template #doc-before>
      <header class="doc-head">
        <div v-if="group" class="kicker">{{ group }}</div>
        <h1>{{ frontmatter.title }}<template v-if="frontmatter.sub"><br><span>{{ frontmatter.sub }}</span></template></h1>
        <p v-if="frontmatter.description" class="lede">{{ frontmatter.description }}</p>
      </header>
    </template>
    <template #layout-bottom><SiteDock /></template>
  </DefaultTheme.Layout>
</template>
