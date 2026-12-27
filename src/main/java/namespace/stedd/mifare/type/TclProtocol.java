package namespace.stedd.mifare.type;

/**
 * Перечисление протоколов ISO14443.
 * @author Namespace Stedd
 */
public enum TclProtocol {

    /**
     * Протокол ISO14443-3.
     */
    ISO144433((byte) 0x00),

    /**
     * Протокол ISO14443-4.
     */
    ISO144434((byte) 0x01),

    ;

    /**
     * Код протокола.
     */
    private final byte code;

    /**
     * Создание протокола ISO14443.
     * @author Namespace Stedd
     * @param code код протокола
     */
    TclProtocol(byte code) {
        this.code = code;
    }

    /**
     * Получение кода протокола.
     * @author Namespace Stedd
     * @return код протокола
     */
    public byte getCode() {
        return this.code;
    }

}
