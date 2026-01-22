<template>
  <div class="min-h-screen flex items-center justify-center bg-back text-front">
    <div class="w-full max-w-md p-8 space-y-6">
      <div class="text-center">
        <h1 class="text-3xl font-bold mb-2">{{ appTitle }}</h1>
        <p class="text-front/70">Please log in to continue</p>
      </div>

      <div v-if="error" class="rounded p-3 border border-front/70 text-front/70 dark:text-back/70 bg-red-300">
        {{ error }}
        <span class="float-right control" @click="error = undefined">✖</span>
      </div>

      <form @submit.prevent="handleLogin" class="space-y-4">
        <div>
          <label class="block text-front/70 mb-1">Username</label>
          <input
            v-model="username"
            type="text"
            class="w-full border border-front/20 rounded p-2 outline-none focus:border-primary text-front bg-gray-200/80 dark:bg-gray-800/80"
            placeholder="Enter your username"
            required
            autofocus
            :disabled="loading"
          />
        </div>

        <div>
          <label class="block text-front/70 mb-1">Password</label>
          <input
            v-model="password"
            type="password"
            class="w-full border border-front/20 rounded p-2 outline-none focus:border-primary text-front bg-gray-200/80 dark:bg-gray-800/80"
            placeholder="Enter your password"
            required
            :disabled="loading"
          />
        </div>

        <div class="flex justify-between items-center">
          <router-link
            v-if="passwordResetEnabled"
            to="/reset-password"
            class="text-primary hover:underline text-sm"
          >
            Forgot password?
          </router-link>
        </div>

        <button
          type="submit"
          class="w-full btn bg-primary/80"
          :disabled="loading"
        >
          {{ loading ? "Logging in..." : "Log in" }}
        </button>
      </form>
    </div>
  </div>
</template>

<script setup lang="ts">
import { onMounted, ref } from "vue";
import { useRouter } from "vue-router";
import { useAuth } from "../composables/useAuth";
import { getConfig } from "../generated/sdk.gen";
import { createClient } from "../generated/client";

const router = useRouter();
const { login, loading } = useAuth();
const client = createClient({ baseUrl: window.location.href });

const username = ref("");
const password = ref("");
const error = ref<string | undefined>();
const appTitle = ref("LDAP-UI");
const passwordResetEnabled = ref(false);

onMounted(async () => {
  // Fetch app title from backend configuration
  try {
    const response = await getConfig({ client });
    if (response.data && typeof response.data === "object") {
      const data = response.data as {
        appTitle?: string;
        passwordResetEnabled?: boolean;
      };
      if (typeof data.appTitle === "string") {
        appTitle.value = data.appTitle;
      }
      if (typeof data.passwordResetEnabled === "boolean") {
        passwordResetEnabled.value = data.passwordResetEnabled;
      }
    }
  } catch (err) {
    // Use default title if config endpoint fails
    console.warn("Failed to fetch app title, using default");
  }
});

async function handleLogin() {
  error.value = undefined;
  try {
    await login(username.value, password.value);
  } catch (err: any) {
    error.value = err.message || "Login failed. Please check your credentials.";
  }
}
</script>
