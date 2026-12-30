/**
 * Dynamic Guard resolver (mirrors Spatie\Permission\Guard).
 * Resolves the active default guard from PermissionRegistrar, app config (`auth.defaults.guard`),
 * or AuthManager (`auth.getDefaultDriver()`) with zero hardcoded guard names.
 */
class Guard {
    protected static $defaultGuard: string = '';

    /**
     * Configure the default guard name (called automatically by PermissionServiceProvider).
     */
    public static setDefaultName(guard: string): void {
        Guard.$defaultGuard = guard;
    }

    /**
     * Resolve the default guard name dynamically.
     */
    public static getDefaultName(source?: any): string {
        const fromRegistrar = source?.getDefaultGuardName?.();
        if (fromRegistrar) return fromRegistrar;

        const fromConfig = source?.config?.get?.('auth.defaults.guard');
        if (fromConfig) return fromConfig;

        const fromAuth = source?.auth?.getDefaultDriver?.();
        if (fromAuth) return fromAuth;

        const globalApp = (globalThis as any).app;
        const fromGlobalConfig = globalApp?.config?.get?.('auth.defaults.guard');
        if (fromGlobalConfig) return fromGlobalConfig;

        const fromGlobalAuth = globalApp?.auth?.getDefaultDriver?.();
        if (fromGlobalAuth) return fromGlobalAuth;

        return Guard.$defaultGuard;
    }
}

export default Guard;
