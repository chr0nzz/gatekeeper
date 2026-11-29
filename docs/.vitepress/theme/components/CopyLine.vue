<script setup lang="ts">
import { ref } from 'vue'

const props = defineProps<{ text: string; label?: string }>()
const copied = ref(false)

function done() {
  copied.value = true
  setTimeout(() => { copied.value = false }, 1400)
}

function copyOldWay() {
  const area = document.createElement('textarea')
  area.value = props.text
  area.style.position = 'fixed'
  area.style.opacity = '0'
  document.body.append(area)
  area.select()
  if (document.execCommand('copy')) done()
  area.remove()
}

function copy() {
  if (navigator.clipboard) navigator.clipboard.writeText(props.text).then(done, copyOldWay)
  else copyOldWay()
}
</script>

<template>
  <div :class="label ? 'copy-step' : 'copy-line'">
    <span v-if="label">{{ label }}</span><code v-else>{{ text }}</code>
    <button type="button" @click="copy">{{ copied ? 'Copied' : 'Copy' }}</button>
  </div>
</template>
