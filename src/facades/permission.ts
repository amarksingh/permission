import Facade from '@ostro/support/facades/facade';
import { Macroable } from '@ostro/support/macro';

/**
 * Facade for the `@ostro/permission` PermissionRegistrar singleton (`'permission'`).
 */
class PermissionFacade extends Facade {
    static getFacadeAccessor() {
        return 'permission';
    }
}

export default Macroable(PermissionFacade);
