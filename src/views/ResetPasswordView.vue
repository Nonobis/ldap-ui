<template>
  <div class="min-h-screen flex items-center justify-center bg-back text-front">
    <div class="w-full max-w-md p-8 space-y-6">
      <div class="text-center">
        <h1 class="text-3xl font-bold mb-2">{{ appTitle }}</h1>
        <p
          v-if="!token && passwordResetEnabled"
          class="text-front/70"
        >
          Enter your email to receive a reset link
        </p>
        <p
          v-else-if="token"
          class="text-front/70"
        >
          Enter your new password
        </p>
        <p
          v-else
          class="text-front/70"
        >
          Password reset by email is not available. Please contact your administrator.
        </p>
      </div>

      <div v-if="error" class="rounded p-3 border border-front/70 text-front/70 dark:text-back/70 bg-red-300">
        {{ error }}
        <span class="float-right control" @click="error = undefined">✖</span>
      </div>

      <div v-if="success" class="rounded p-3 border border-front/70 text-front/70 dark:text-back/70 bg-emerald-300">
        {{ success }}
      </div>

      <form
        v-if="!token && !success && passwordResetEnabled"
        @submit.prevent="handleRequestReset"
        class="space-y-4"
      >
        <div>
          <label class="block text-front/70 mb-1">Email</label>
          <input
            v-model="email"
            type="email"
            class="w-full border border-front/20 rounded p-2 outline-none focus:border-primary text-front bg-gray-200/80 dark:bg-gray-800/80"
            placeholder="Enter your email"
            required
            autofocus
            :disabled="loading"
          />
        </div>

        <button
          type="submit"
          class="w-full btn bg-primary/80"
          :disabled="loading"
        >
          {{ loading ? "Sending..." : "Send Reset Link" }}
        </button>

        <div class="text-center">
          <router-link to="/login" class="text-primary hover:underline text-sm">
            Back to login
          </router-link>
        </div>
      </form>

      <form
        v-if="token && !success"
        @submit.prevent="handleResetPassword"
        class="space-y-4"
      >
        <div>
          <label class="block text-front/70 mb-1">New Password</label>
          <input
            v-model="newPassword"
            type="password"
            class="w-full border border-front/20 rounded p-2 outline-none focus:border-primary text-front bg-gray-200/80 dark:bg-gray-800/80"
            placeholder="Enter new password"
            required
            autofocus
            :disabled="loading"
          />
        </div>

        <div>
          <label class="block text-front/70 mb-1">Confirm Password</label>
          <input
            v-model="confirmPassword"
            type="password"
            class="w-full border border-front/20 rounded p-2 outline-none focus:border-primary text-front bg-gray-200/80 dark:bg-gray-800/80"
            :class="{ 'border-danger': confirmPassword && !passwordsMatch }"
            placeholder="Confirm new password"
            required
            :disabled="loading"
          />
          <p v-if="confirmPassword && !passwordsMatch" class="text-danger text-sm mt-1">
            Passwords do not match
          </p>
        </div>

        <button
          type="submit"
          class="w-full btn bg-primary/80"
          :disabled="loading || !passwordsMatch"
        >
          {{ loading ? "Resetting..." : "Reset Password" }}
        </button>

        <div class="text-center">
          <router-link to="/login" class="text-primary hover:underline text-sm">
            Back to login
          </router-link>
        </div>
      </form>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from "vue";
import { useRoute, useRouter } from "vue-router";
import { postRequestPasswordReset, postResetPassword, getConfig } from "../generated/sdk.gen";
import { createClient } from "../generated/client";

const route = useRoute();
const router = useRouter();
const client = createClient({ baseUrl: window.location.href });

const token = ref<string | null>(null);
const email = ref("");
const newPassword = ref("");
const confirmPassword = ref("");
const loading = ref(false);
const error = ref<string | undefined>();
const success = ref<string | undefined>();
const appTitle = ref("LDAP-UI");
const passwordResetEnabled = ref(false);

const passwordsMatch = computed(
  () => newPassword.value && newPassword.value === confirmPassword.value
);

onMounted(async () => {
  const tokenParam = route.query.token as string | undefined;
  if (tokenParam) {
    token.value = tokenParam;
  }

  // Fetch app configuration (including app title and password reset capability)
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
    // Use defaults if config endpoint fails
    console.warn("Failed to fetch config, using defaults");
  }
});

async function handleRequestReset() {
  error.value = undefined;
  success.value = undefined;
  if (!passwordResetEnabled.value) {
    error.value =
      "Password reset by email is not available. Please contact your administrator.";
    return;
  }
  loading.value = true;

  try {
    await postRequestPasswordReset({
      body: { email: email.value },
      client,
    });
    success.value = "If an account with that email exists, a password reset link has been sent.";
    email.value = "";
  } catch (err: any) {
    error.value =
      err.response?.data?.detail?.[0] ||
      "Failed to send reset email. Please try again later.";
  } finally {
    loading.value = false;
  }
}

async function handleResetPassword() {
  if (!passwordsMatch.value) {
    error.value = "Passwords do not match";
    return;
  }

  error.value = undefined;
  loading.value = true;

  try {
    await postResetPassword({
      body: {
        token: token.value!,
        new_password: newPassword.value,
      },
      client,
    });
    success.value = "Password has been reset successfully. Redirecting to login...";
    setTimeout(() => {
      router.push("/login");
    }, 2000);
  } catch (err: any) {
    error.value =
      err.response?.data?.detail?.[0] ||
      "Failed to reset password. The token may be invalid or expired.";
  } finally {
    loading.value = false;
  }
}
</script>
