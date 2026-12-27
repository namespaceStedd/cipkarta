package namespace.stedd.mifare.desfire;

/**
 * Перечисление требований по доступу для выполнения операции у карт Mifare DES Fire.
 * @author Namespace Stedd
 */
public enum AccessRequirements {

    /**
     * Требуется аутентификация по мастер-ключу приложения.
     */
    MasterKeyAuthentication((byte) 0x00),

    /**
     * Требуется аутентификация по ключу приложения 1.
     */
    AppKey1Authentication((byte) 0x01),

    /**
     * Требуется аутентификация по ключу приложения 2.
     */
    AppKey2Authentication((byte) 0x02),

    /**
     * Требуется аутентификация по ключу приложения 3.
     */
    AppKey3Authentication((byte) 0x03),

    /**
     * Требуется аутентификация по ключу приложения 4.
     */
    AppKey4Authentication((byte) 0x04),

    /**
     * Требуется аутентификация по ключу приложения 5.
     */
    AppKey5Authentication((byte) 0x05),

    /**
     * Требуется аутентификация по ключу приложения 6.
     */
    AppKey6Authentication((byte) 0x06),

    /**
     * Требуется аутентификация по ключу приложения 7.
     */
    AppKey7Authentication((byte) 0x07),

    /**
     * Требуется аутентификация по ключу приложения 8.
     */
    AppKey8Authentication((byte) 0x08),

    /**
     * Требуется аутентификация по ключу приложения 9.
     */
    AppKey9Authentication((byte) 0x09),

    /**
     * Требуется аутентификация по ключу приложения 10.
     */
    AppKey10Authentication((byte) 0x0a),

    /**
     * Требуется аутентификация по ключу приложения 11.
     */
    AppKey11Authentication((byte) 0x0b),

    /**
     * Требуется аутентификация по ключу приложения 12.
     */
    AppKey12Authentication((byte) 0x0c),

    /**
     * Требуется аутентификация по ключу приложения 13.
     */
    AppKey13Authentication((byte) 0x0d),

    /**
     * Свободный доступ
     * (или требуется аутентификация по аналогичному ключу – для команды ChangeKey).
     */
    Free((byte) 0x0e),

    /**
     * Доступ закрыт
     * (или все ключи приложения, кроме мастер-ключа заморожены – для команды ChangeKey).
     */
    Private((byte) 0x0f),

    ;

    /**
     * Код требования по доступу для выполнения операции.
     */
    private final byte code;

    /**
     * Создание требования по доступу для выполнения операции.
     * @author Namespace Stedd
     * @param code код требования по доступу для выполнения операции
     */
    AccessRequirements(byte code) {
        this.code = code;
    }

    /**
     * Получение кода требования по доступу для выполнения операции.
     * @author Namespace Stedd
     * @return код требования по доступу для выполнения операции
     */
    public byte getCode() {
        return this.code;
    }

}
