package namespace.stedd.mifare.iso7816;

import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.data.type.number.Math;
import org.checkerframework.checker.nullness.qual.NonNull;

/**
 * Информация о холдерах.
 *
 * @param count  Количество холдеров.
 * @param active Активированная контактная карта.
 * @param curNo  Номер холдера рабочей контактной карты (0..Count).
 * @param wti    Максимальное время ожидания ATR.
 * @author Namespace Stedd
 */
public record HoldersInfo(int count, int active, int curNo, int wti) {

    /**
     * Создание информации о холдерах.
     *
     * @param count  количество холдеров
     * @param active активированная контактная карта
     * @param curNo  номер холдера рабочей контактной карты (0..Count)
     * @param wti    максимальное время ожидания ATR
     * @author Namespace Stedd
     */
    public HoldersInfo {
    }

    /**
     * Создание информации о холдерах.
     *
     * @param data данные, пришедшие со считывателя
     * @return информация о холдерах
     * @author Namespace Stedd
     */
    public static HoldersInfo of(byte[] data) {
        // Приведение массива к подходящей длине
        data = ExoCollection.leadToLength(4, data);
        // Распаковка данных
        int count = data[0];
//        int active = switch (data[1]) {
//            case 0x01 -> 1;
//            case 0x02 -> 2;
//            case 0x04 -> 3;
//            case 0x08 -> 4;
//            default -> 0;
//        };
        int active = Math.degreeOf(java.lang.Math.clamp(data[1], 1, 15), 2).intValue() + 1;
//        if (active < 0 || active > 4) {
//            active = 0;
//        }
        int curNo = data[2];
        int wti = 10 * data[3];
        // Создание информации
        return new HoldersInfo(count, active, curNo, wti);
    }

    /**
     * Получение количества холдеров.
     *
     * @return количество холдеров
     * @author Namespace Stedd
     */
    @Override
    public int count() {
        return this.count;
    }

    /**
     * Получение активированной контактной карты.
     *
     * @return активированная контактная карта
     * @author Namespace Stedd
     */
    @Override
    public int active() {
        return this.active;
    }

    /**
     * Получение номера холдера рабочей контактной карты (0..Count).
     *
     * @return номер холдера рабочей контактной карты (0..Count)
     * @author Namespace Stedd
     */
    @Override
    public int curNo() {
        return this.curNo;
    }

    /**
     * Получение максимального времени ожидания ATR.
     *
     * @return максимальное время ожидания ATR
     * @author Namespace Stedd
     */
    @Override
    public int wti() {
        return this.wti;
    }

    /**
     * Преобразование информации о холдерах в строку.
     *
     * @return строчная информация о холдерах
     * @author Namespace Stedd
     */
    @NonNull
    @Override
    public String toString() {
        return "Активированная контактная карта: №" + this.active +
                ", номер холдера рабочей контактной карты: №" + this.curNo +
                " (всего: " + this.count + " холдеров)" +
                ", максимальное время ожидания ATR: " + this.wti + " мс";
    }

}
