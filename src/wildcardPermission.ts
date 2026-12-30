/**
 * Apache Shiro / Spatie-style hierarchical wildcard permission matcher.
 * Examples:
 * - `posts.*` implies `posts.edit`, `posts.edit.12`
 * - `posts.create,edit.*` implies `posts.edit.5`
 * - `*` implies any permission
 */
class WildcardPermission {
    public static readonly WILDCARD_TOKEN = '*';
    public static readonly PART_DELIMITER = '.';
    public static readonly SUBPART_DELIMITER = ',';

    /**
     * Determine whether `storedPermission` implies `requestedPermission`.
     */
    public static implies(storedPermission: string, requestedPermission: string): boolean {
        if (storedPermission === requestedPermission || storedPermission === WildcardPermission.WILDCARD_TOKEN) {
            return true;
        }

        const storedParts = storedPermission.split(WildcardPermission.PART_DELIMITER);
        const requestedParts = requestedPermission.split(WildcardPermission.PART_DELIMITER);

        for (let i = 0; i < requestedParts.length; i++) {
            if (i >= storedParts.length) {
                return storedParts[storedParts.length - 1] === WildcardPermission.WILDCARD_TOKEN;
            }

            const storedSubparts = storedParts[i].split(WildcardPermission.SUBPART_DELIMITER);
            if (storedSubparts.includes(WildcardPermission.WILDCARD_TOKEN)) {
                continue;
            }

            const requestedSubparts = requestedParts[i].split(WildcardPermission.SUBPART_DELIMITER);
            const allMatched = requestedSubparts.every((sub) => storedSubparts.includes(sub));
            if (!allMatched) {
                return false;
            }
        }

        for (let i = requestedParts.length; i < storedParts.length; i++) {
            if (storedParts[i] !== WildcardPermission.WILDCARD_TOKEN) {
                return false;
            }
        }

        return true;
    }
}

export default WildcardPermission;
