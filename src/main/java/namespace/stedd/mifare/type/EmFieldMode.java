package namespace.stedd.mifare.type;

/**
 * Перечисление режимов работы электромагнитного поля.
 * <ul>
 *     Биты 6-4 - текущий режим электромагнитного поля:
 *     <li>000 - режим ISO 14443-A (скорость см. биты 3-0)</li>
 *     <li>001 - режим ISO 14443-B (скорость см. биты 3-0)</li>
 *     <li>100 - режим ICODE SLI ISO 15693</li>
 * </ul>
 * @author Namespace Stedd
 */
public enum EmFieldMode {

    /**
     * Режим ISO 14443-A.
     */
    ISO14443A("ISO 14443-A"),

    /**
     * Режим ISO 14443-B.
     */
    ISO14443B("ISO 14443-B"),

    /**
     * Режим ICODE SLI ISO 15693.
     */
    ICODE_SLI_ISO15693("ICODE SLI ISO 15693"),

    ;

    /**
     * Название режима.
     */
    private final String name;

    /**
     * Создание режима работы электромагнитного поля.
     * @author Namespace Stedd
     * @param name название режима
     */
    EmFieldMode(String name) {
        this.name = name;
    }

    /**
     * Получение режима работы электромагнитного поля по побитовому номеру.
     * @author Namespace Stedd
     * @param number побитовый номер
     * @return режим работы электромагнитного поля
     */
    public static EmFieldMode of(int number) {
        if (number == 0b000) {
            return ISO14443A;
        }
        if (number == 0b001) {
            return ISO14443B;
        }
        if (number == 0b100) {
            return ICODE_SLI_ISO15693;
        }
        return null;
    }

    /**
     * Преобразование режима работы электромагнитного поля в биты.
     * @author Namespace Stedd
     * @return биты режима работы электромагнитного поля
     */
    public byte toBits() {
        return switch (this) {
            case ISO14443A -> 0b000;
            case ISO14443B -> 0b001;
            case ICODE_SLI_ISO15693 -> 0b100;
        };
    }

    /**
     * Преобразование режима работы электромагнитного поля со скоростями в байт.
     * @author Namespace Stedd
     * @param receivingSpeed устанавливаемая скорость приема в режимах ISO 14443
     *                       (поток данных от карты к считывателю)
     * @param sendingSpeed устанавливаемая скорость передачи в режимах ISO 14443
     *                     (поток данных от считывателя к карте)
     * @return байт режима работы электромагнитного поля со скоростями
     */
    public byte toSpeedingBits(short receivingSpeed, short sendingSpeed) {
        // Формирование правильных байт
        return Speed.addSpeedingBits(this.toBits(), receivingSpeed, sendingSpeed);
    }

    /**
     * Преобразование режима работы электромагнитного поля в строку.
     * @author Namespace Stedd
     * @return строчный режим работы электромагнитного поля
     */
    @Override
    public String toString() {
        return this.name;
    }

    /**
     * Скорость приёма-передачи данных в режимах ISO 14443.
     * @author Namespace Stedd
     */
    public static class Speed {

        /**
         * Получение скорости в кбод по коэффициенту.
         * @author Namespace Stedd
         * @param coefficient коэффициент
         * @return скорость в кбод
         */
        public static short getSpeed(int coefficient) {
            return (short) (106 * Math.pow(2, coefficient));
        }

        /**
         * Получение скорости в кбод в виде битов.
         * @author Namespace Stedd
         * @param speed скорость в кбод
         * @return скорость в кбод в виде битов
         */
        public static byte getSpeedBits(short speed) {
            return (byte) (namespace.stedd.data.type.number.Math.degreeOf(speed / 106., 2).byteValue() & 0b11);
        }

        /**
         * Добавление битов скоростей к текущему байту.
         * @author Namespace Stedd
         * @param origin оригинальный байт – куда приписываются байты скорости
         * @param receivingSpeed устанавливаемая скорость приёма в режимах ISO 14443
         *                       (поток данных от карты к считывателю)
         * @param sendingSpeed устанавливаемая скорость передачи в режимах ISO 14443
         *                     (поток данных от считывателя к карте)
         * @return байт с битами скоростей
         */
        public static byte addSpeedingBits(byte origin, short receivingSpeed, short sendingSpeed) {
            origin = (byte) (origin << 2);
            origin = (byte) (origin + (getSpeedBits(receivingSpeed) & 0b11));
            origin = (byte) (origin << 2);
            origin = (byte) (origin + (getSpeedBits(sendingSpeed) & 0b11));
            return origin;
        }

    }

}
