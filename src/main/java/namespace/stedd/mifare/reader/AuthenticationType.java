package namespace.stedd.mifare.reader;

/**
 * Тип аутентификации.
 * @author Namespace Stedd
 */
public enum AuthenticationType {

    Reset((byte) 0x00),

    Authentication((byte) 0xaa),

    ;

    /**
     * Код аутентификации.
     */
    private final byte code;

    /**
     * Создание типа аутентификации.
     * @author Namespace Stedd
     * @param code тип аутентификации
     */
    AuthenticationType(byte code) {
        this.code = code;
    }

    /**
     * Получение типа аутентификации.
     * @author Namespace Stedd
     * @return тип аутентификации
     */
    public byte getCode() {
        return this.code;
    }

}
