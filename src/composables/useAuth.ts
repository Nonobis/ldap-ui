import { ref } from "vue";
import { useRouter } from "vue-router";
import { getWhoAmI, postLogin, postLogout } from "../generated/sdk.gen";
import { createClient } from "../generated/client";

const user = ref<string | null>(null);
const loading = ref(false);

// Create client with global error interceptor to redirect to login on 401
const client = createClient({
  baseUrl: window.location.href,
});

// Add response interceptor to redirect to login on 401 Unauthorized
client.interceptors.response.use(async (response: Response, request: Request) => {
  // Check if response is a 401 Unauthorized
  if (response.status === 401) {
    // Don't redirect if we're already on login or reset-password page
    const currentPath = window.location.pathname;
    if (currentPath !== "/login" && currentPath !== "/reset-password") {
      // Clear user state
      user.value = null;
      // Redirect to login with current path as redirect parameter
      const redirectPath = encodeURIComponent(window.location.pathname + window.location.search);
      window.location.href = `/login?redirect=${redirectPath}`;
    }
  }
  // Return the response so it can be handled normally
  return response;
});

// Add error interceptor to handle network errors and other exceptions
client.interceptors.error.use(async (error: any, response: Response | undefined, request: Request) => {
  // For network errors, response will be undefined, so we can't check status
  // But we can check if error has a response property
  const status = response?.status || (error?.response as Response)?.status;
  if (status === 401) {
    // Don't redirect if we're already on login or reset-password page
    const currentPath = window.location.pathname;
    if (currentPath !== "/login" && currentPath !== "/reset-password") {
      // Clear user state
      user.value = null;
      // Redirect to login with current path as redirect parameter
      const redirectPath = encodeURIComponent(window.location.pathname + window.location.search);
      window.location.href = `/login?redirect=${redirectPath}`;
    }
  }
  // Return the error so it can be handled by the caller if needed
  return error;
});

export function useAuth() {
  const router = useRouter();

  async function checkAuth(): Promise<boolean> {
    try {
      loading.value = true;
      const response = await getWhoAmI({ client });
      if (response.data) {
        user.value = response.data;
        return true;
      }
      return false;
    } catch (error) {
      user.value = null;
      return false;
    } finally {
      loading.value = false;
    }
  }

  async function login(username: string, password: string): Promise<void> {
    loading.value = true;
    try {
      await postLogin({
        body: { username, password },
        client,
      });
      // Check auth to get user DN
      await checkAuth();
      router.push("/");
    } catch (error: any) {
      throw new Error(
        error.response?.data?.detail?.[0] || "Login failed. Please check your credentials."
      );
    } finally {
      loading.value = false;
    }
  }

  async function logout(): Promise<void> {
    try {
      await postLogout({ client });
      user.value = null;
      router.push("/login");
    } catch (error) {
      // Even if logout fails, clear local state
      user.value = null;
      router.push("/login");
    }
  }

  return {
    user,
    loading,
    checkAuth,
    login,
    logout,
  };
}
