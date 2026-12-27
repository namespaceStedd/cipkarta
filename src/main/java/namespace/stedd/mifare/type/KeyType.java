package namespace.stedd.mifare.type;

/**
 * Перечисление типов ключей.
 * @author Namespace Stedd
 */
public enum KeyType {

    /*
     * key_type[1] – тип ключа:
     * 0x60 - Key A,
     * 0x61 - Key B;
     * AKA
     * KeyType[1] - тип Mifare-ключа: 0x0a - KeyA, иначе KeyB;
     */

    /**
     * Ключ типа A (AES Sector Keys).
     */
    KeyA((byte) 0x60, (byte) 0x0a),

    /**
     * Ключ типа B (AES Sector Keys).
     */
    KeyB((byte) 0x61, (byte) 0x0b),

    ;

    /**
     * Код ключа.
     */
    private final byte code;

    /**
     * Код ключа для SAM-модуля.
     */
    private final byte samCode;

    /**
     * Создание типа ключа.
     * @author Namespace Stedd
     * @param code код ключа
     * @param samCode код ключа для SAM-модуля
     */
    KeyType(byte code, byte samCode) {
        this.code = code;
        this.samCode = samCode;
    }

    /**
     * Получение кода ключа.
     * @author Namespace Stedd
     * @return код ключа
     */
    public byte getCode() {
        return this.code;
    }

    /**
     * Получение кода ключа для SAM-модуля.
     * @author Namespace Stedd
     * @return код ключа для SAM-модуля
     */
    public byte getSamCode() {
        return this.samCode;
    }

}
