package namespace.stedd.mifare.type;

/**
 * Перечисление режимов UID (режимов, в который переводится карта).
 * @author Namespace Stedd
 */
public enum UidMode {

    /**
     * Антиколлизия и выбор
     * с помощью двойного размера UID карты
     * в соответствии с ISO/IEC 14443-3.
     */
    UIDF0((byte) 0x00),

    /**
     * Антиколлизия и выбор
     * с помощью двойного размера UID карты
     * в соответствии с ISO/IEC 14443-3
     * и дополнительного использования быстрого доступа к процессу выбора.
     */
    UIDF1((byte) 0x40),

    /**
     * Антиколлизия и выбор
     * с помощью одного случайного размера идентификатора
     * в соответствии с ISO/IEC 14443-3.
     */
    UIDF2((byte) 0x20),

    /**
     * Антиколлизия и выбор
     * с помощью одноразмерного NUID
     * в соответствии с ISO/IEC 14443-3,
     * где NUID вычисляется из 7-байтового UID.
     */
    UIDF3((byte) 0x60),

    ;

    /**
     * Код режима UID.
     */
    private final byte code;

    /**
     * Создание режима UID.
     * @author Namespace Stedd
     * @param code код режима UID
     */
    UidMode(byte code) {
        this.code = code;
    }

    /**
     * Получение кода режима UID.
     * @author Namespace Stedd
     * @return код режима UID
     */
    public byte getCode() {
        return this.code;
    }

}
