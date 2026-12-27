package namespace.stedd.mifare.plus;

/**
 * Перечисление типов уровней SL.
 * @author Namespace Stedd
 */
public enum SlType {

    /**
     * Уровень SL0.
     */
    SL0((byte) 0x00, (byte) 0x00),

    /**
     * Уровень SL1.
     */
    SL1((byte) 0x01, (byte) 0x00),

    /**
     * Смешанный уровень SL1, SL3.
     */
    SL1SL3((byte) 0x02, (byte) 0x04),

    /**
     * Уровень SL3.
     */
    SL3((byte) 0x03, (byte) 0x0c),

    ;

    /**
     * Текущий уровень.
     */
    private final byte level;

    /**
     * Код уровня для аутентификации.
     */
    private final byte authenticationCode;

    /**
     * Создание типа уровня SL.
     * @author Namespace Stedd
     * @param level текущий уровень
     * @param authenticationCode код уровня для аутентификации
     */
    SlType(byte level, byte authenticationCode) {
        this.level = level;
        this.authenticationCode = authenticationCode;
    }

    /**
     * Получение текущего уровня.
     * @author Namespace Stedd
     * @return текущий уровень
     */
    public byte getLevel() {
        return this.level;
    }

    /**
     * Получение кода уровня для аутентификации.
     * @author Namespace Stedd
     * @return код уровня для аутентификации
     */
    public byte getAuthenticationCode() {
        return this.authenticationCode;
    }

}
