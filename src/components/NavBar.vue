<template>
  <nav class="px-4 flex flex-col md:flex-row items-center mt-0 py-1 bg-primary/40 gap-2 w-full">
    <div class="flex items-center flex-shrink-0">
      <i class="cursor-pointer glyph fa-bars fa-lg pt-1 mr-4 md:hidden" @click="collapsed = !collapsed"></i>

      <i class="cursor-pointer fa fa-lg mr-2" :class="treeOpen ? 'fa-list-alt' : 'fa-list-ul'"
        @click="emit('update:treeOpen', !treeOpen)"></i>
      <node-label oc="person" :dn="user" @select-dn="emit('select-dn', $event)" class="text-lg" />
    </div>

    <div class="flex items-center space-x-4 text-lg flex-1 min-w-0 justify-end" v-show="!collapsed">
      <!-- Right aligned nav items -->
      <span class="cursor-pointer whitespace-nowrap flex-shrink-0" @click="emit('show-modal', 'ldif-import')">Import…</span>

      <dropdown-menu title="Schema" class="flex-shrink-0">
        <li role="menuitem" v-for="key in app?.schema.objectClasses.keys()" :key="key" @click="emit('show-oc', key)">
          {{ key }}
        </li>
      </dropdown-menu>

      <form @submit.prevent="search" class="flex-shrink min-w-0" style="max-width: min(200px, 20vw);">
        <input
          class="glyph px-2 py-1 rounded focus:border focus:border-front/80 outline-none text-front dark:bg-gray-800/80 w-full"
          autofocus :placeholder="' \uf002'" name="q" @focusin="input?.select()" accesskey="k" @keyup.esc="query = ''"
          id="nav-search" ref="input" />
        <search-results for="nav-search" @select-dn="
          query = '';
        emit('select-dn', $event);
        " :shorten="baseDn" :query="query" />
      </form>

      <dropdown-menu title="" class="flex-shrink-0">
        <template #button-content>
          <i class="fa fa-user"></i>
        </template>
        <li role="menuitem" @click="handleLogout" class="cursor-pointer">
          Logout
        </li>
      </dropdown-menu>
    </div>
  </nav>
</template>

<script setup lang="ts">
import { inject, nextTick, ref } from "vue";
import DropdownMenu from "./ui/DropdownMenu.vue";
import type { Provided } from "./Provided";
import NodeLabel from "./NodeLabel.vue";
import SearchResults from "./SearchResults.vue";
import { useAuth } from "../composables/useAuth";

const app = inject<Provided>("app"),
  input = ref<HTMLInputElement | null>(null),
  query = ref(""),
  collapsed = ref(false),
  { logout } = useAuth(),
  emit = defineEmits<{
    "select-dn": [dn?: string];
    "show-modal": [name: string];
    "show-oc": [name: string];
    "update:treeOpen": [open: boolean];
  }>();

defineProps<{
  baseDn?: string;
  treeOpen: boolean;
  user: string;
}>();

function search() {
  query.value = "";
  nextTick(() => {
    query.value = input?.value?.value || "";
  });
}

async function handleLogout() {
  await logout();
}
</script>
