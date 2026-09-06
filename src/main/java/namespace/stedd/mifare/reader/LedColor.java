package namespace.stedd.mifare.reader;

import namespace.stedd.data.type.ExObject;

/**
 * Перечисление используемых цветов светодиода.
 * @author Namespace Stedd
 */
public enum LedColor implements ExObject {

    /**
     * Чёрный цвет (отсутствие любого из цветов).
     */
    Black(0b0, 0b0, 0b0),

    /**
     * Синий цвет.
     */
    Blue(0b0, 0b0, 0b1),

    /**
     * Зелёный цвет.
     */
    Green(0b0, 0b1, 0b0),

    /**
     * Бирюзовый цвет.
     */
    Turquoise(0b0, 0b1, 0b1),

    /**
     * Красный цвет.
     */
    Red(0b1, 0b0, 0b0),

    /**
     * Фиолетовый цвет.
     */
    Violet(0b1, 0b0, 0b1),

    /**
     * Жёлто-ооранжевый цвет.
     */
    YellowOrange(0b1, 0b1, 0b0),

    /**
     * Белый цвет (присутствие всех цветов).
     */
    White(0b1, 0b1, 0b1),

    ;

    private final int red;
    private final int green;
    private final int blue;

    /**
     * Создание используемого цвета светодиода.
     * @author Namespace Stedd
     * @param red присутствие красного цвета
     * @param green присутствие зелёного цвета
     * @param blue присутствие синего цвета
     */
    LedColor(int red, int green, int blue) {
        this.red = red;
        this.green = green;
        this.blue = blue;
    }

    /**
     * Получение присутствия красного цвета.
     * @author Namespace Stedd
     * @return присутствие красного цвета
     */
    public int getRed() {
        return this.red;
    }

    /**
     * Получение присутствия зелёного цвета.
     * @author Namespace Stedd
     * @return присутствие зелёного цвета
     */
    public int getGreen() {
        return this.green;
    }

    /**
     * Получение присутствия синего цвета.
     * @author Namespace Stedd
     * @return присутствие синего цвета
     */
    public int getBlue() {
        return this.blue;
    }

    /**
     * Преобразование используемого цвета светодиода в байт.
     * @author Namespace Stedd
     * @return байт цвета светодиода
     */
    public byte toByte() {
        return (byte) ((this.red & 0b1) + (this.green << 1 & 0b10) + (this.blue << 2 & 0b100));
    }

    /**
     * Преобразование используемого цвета светодиода в строку.
     * @author Namespace Stedd
     * @return строчный используемый цвет светодиода
     */
    @Override
    public String toString() {
        return this.name() +
                " (R: " + (this.red > 0 ? 255 : 0) +
                ", G: " + (this.green > 0 ? 255 : 0) +
                ", B: " + (this.blue > 0 ? 255 : 0) +
                ')';
    }

}
