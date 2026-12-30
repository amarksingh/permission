import BaseGuardDoesNotMatch from '@ostro/contracts/permission/guardDoesNotMatch';

/**
 * Exception thrown when a role/permission guard does not match the model's guard.
 */
class GuardDoesNotMatch extends BaseGuardDoesNotMatch {
    constructor(message: string) {
        super(message);
        this.name = 'GuardDoesNotMatch';
        Object.setPrototypeOf(this, new.target.prototype);
    }

    public static create(givenGuard: string, expectedGuards: string[]): GuardDoesNotMatch {
        return new GuardDoesNotMatch(
            `The given role or permission should use guard \`${expectedGuards.join(', ')}\` instead of \`${givenGuard}\`.`
        );
    }
}

export default GuardDoesNotMatch;
