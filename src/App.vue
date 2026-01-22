<template>
  <router-view />
</template>

<script setup lang="ts">
import { onBeforeMount } from "vue";
import { useRouter } from "vue-router";
import { useAuth } from "./composables/useAuth";

const router = useRouter();
const { checkAuth, user } = useAuth();

onBeforeMount(async () => {
  // Setup navigation guard
  router.beforeEach(async (to, from, next) => {
    // Check authentication status
    const authenticated = await checkAuth();
    
    // If route requires auth and user is not authenticated, redirect to login
    if (to.meta.requiresAuth && !authenticated) {
      next({ name: "login", query: { redirect: to.fullPath } });
      return;
    }
    
    // If user is already logged in and tries to access login page, redirect to home
    if (to.name === "login" && authenticated) {
      next({ name: "home" });
      return;
    }
    
    // Allow access to reset-password page regardless of auth status
    if (to.name === "reset-password") {
      next();
      return;
    }
    
    // For any other route, if not authenticated, redirect to login
    if (!authenticated && to.name !== "login" && to.name !== "reset-password") {
      next({ name: "login", query: { redirect: to.fullPath } });
      return;
    }
    
    // Allow navigation
    next();
  });
});
</script>

<style>
.control {
  @apply opacity-70 hover:opacity-90 cursor-pointer select-none leading-none pt-1 pr-1;
}

button,
.btn,
[type="button"] {
  @apply px-3 py-2 rounded text-back dark:text-front font-medium outline-none;
}

button.btn {
  @apply border-solid border-back border-2 focus:border-primary dark:focus:border-front;
}

select {
  background: url(data:image/svg+xml;base64,PHN2ZyBpZD0iTGF5ZXJfMSIgZGF0YS1uYW1lPSJMYXllciAxIiB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCA2IDEwIj4KICA8cG9seWdvbiBmaWxsPSJncmF5IiBwb2ludHM9IjEuNDEgNC42NyAyLjQ4IDMuMTggMy41NCA0LjY3IDEuNDEgNC42NyIgLz4KICA8cG9seWdvbiBmaWxsPSJncmF5IiBwb2ludHM9IjMuNTQgNS4zMyAyLjQ4IDYuODIgMS40MSA1LjMzIDMuNTQgNS4zMyIgLz4KPC9zdmc+) no-repeat right;
  appearance: none;
}

.glyph {
  font-family: sans-serif, FontAwesome;
  font-style: normal;
}

.fade-enter-active,
.fade-leave-active {
  transition: opacity 0.5s ease;
}

.fade-enter-from,
.fade-leave-to {
  opacity: 0;
}
</style>
