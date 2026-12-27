package namespace.stedd.mifare.iso18092;

/**
 * Перечисление типов отмены выбора NFC-карты.
 * @author Namespace Stedd
 */
public enum Deselect {

    /**
     * Deselect Request – классический запрос на отмену выбора карты,
     * за которым должен последовать ответ Deselect Response.
     */
    PHPAL_I18092MPI_DESELECT_DSL((byte) 0x08),

    /**
     * Release Request – запрос на отмену выбора карты с иным способом действия.
     */
    PHPAL_I18092MPI_DESELECT_RLS((byte) 0x0a),

    ;

    /**
     * Код типа отмены.
     */
    private final byte code;

    /**
     * Создание типа отмены выбора NFC-карты.
     * @author Namespace Stedd
     * @param code код типа отмены
     */
    Deselect(byte code) {
        this.code = code;
    }

    /**
     * Получение кода типа отмены.
     * @author Namespace Stedd
     * @return код типа отмены
     */
    public byte getCode() {
        return this.code;
    }

}
