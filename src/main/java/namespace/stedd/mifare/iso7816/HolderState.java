package namespace.stedd.mifare.iso7816;

import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.data.type.ExoNumber;
import org.checkerframework.checker.nullness.qual.NonNull;

import java.util.Arrays;

/**
 * Состояние холдера.
 *
 * @param numHolder Номер холдера = 1, 2....
 * @param workable  Показатель того, является ли контактная карта рабочей.
 * @param active    Показатель активированности контактной карты.
 * @param prot      Протокол T=(0 или 1).
 * @param fd        Параметры обмена (значение PPS1 из ISO 7816-3, п.9.2, п.8.3).
 * @param fkhz      Частота тактирования (кГц).
 * @param br        Скорость обмена (бод).
 * @author Namespace Stedd
 */
public record HolderState(int numHolder, boolean workable, boolean active, byte prot, byte fd, short fkhz, int br) {

    /**
     * Создание состояния холдера.
     *
     * @param numHolder номер холдера = 1, 2...
     * @param workable  показатель того, является ли контактная карта рабочей
     * @param active    показатель активированности контактной карты
     * @param prot      протокол T=(0 или 1)
     * @param fd        параметры обмена (значение PPS1 из ISO 7816-3, п.9.2, п.8.3)
     * @param fkhz      частота тактирования (кГц)
     * @param br        скорость обмена (бод)
     * @author Namespace Stedd
     */
    public HolderState {
    }

    /**
     * Создание состояния холдера.
     *
     * @param numHolder номер холдера = 1, 2...
     * @param data      данные, пришедшие со считывателя
     * @return состояние холдера
     * @author Namespace Stedd
     */
    public static HolderState of(int numHolder, byte[] data) {
        // Приведение массива к подходящей длине
        data = ExoCollection.leadToLength(9, data);
        // Распаковка данных
        boolean workable = ((data[0] >> 1) & 0b1) == 0b1;
        boolean active = (data[0] & 0b1) == 0b1;
        byte prot = (byte) Math.clamp(data[1], 0, 1);
        byte fd = data[2];
        short fkhz = ExoNumber.toShort(data[3], data[4]);
        int br = ExoNumber.toInteger(Arrays.copyOfRange(data, 5, data.length));
        // Создание информации
        return new HolderState(numHolder, workable, active, prot, fd, fkhz, br);
    }

    /**
     * Получение номера холдера = 1, 2....
     *
     * @return номер холдера = 1, 2...
     * @author Namespace Stedd
     */
    @Override
    public int numHolder() {
        return this.numHolder;
    }

    /**
     * Получение показателя того, является ли контактная карта рабочей.
     *
     * @return показатель того, является ли контактная карта рабочей
     * @author Namespace Stedd
     */
    @Override
    public boolean workable() {
        return this.workable;
    }

    /**
     * Получение показателя активированности контактной карты.
     *
     * @return показатель активированности контактной карты
     * @author Namespace Stedd
     */
    @Override
    public boolean active() {
        return this.active;
    }

    /**
     * Получение протокола T=(0 или 1).
     *
     * @return протокол T=(0 или 1)
     * @author Namespace Stedd
     */
    @Override
    public byte prot() {
        return this.prot;
    }

    /**
     * Получение параметров обмена (значение PPS1 из ISO 7816-3, п.9.2, п.8.3).
     *
     * @return параметры обмена (значение PPS1 из ISO 7816-3, п.9.2, п.8.3)
     * @author Namespace Stedd
     */
    @Override
    public byte fd() {
        return this.fd;
    }

    /**
     * Получение частоты тактирования (кГц).
     *
     * @return частота тактирования (кГц)
     * @author Namespace Stedd
     */
    @Override
    public short fkhz() {
        return this.fkhz;
    }

    /**
     * Получение скорости обмена (бод).
     *
     * @return скорость обмена (бод)
     * @author Namespace Stedd
     */
    @Override
    public int br() {
        return this.br;
    }

    /**
     * Преобразование состояния холдера в строку.
     *
     * @return строчное состояние холдера
     * @author Namespace Stedd
     */
    @NonNull
    @Override
    public String toString() {
        return "Контактная карта №" + this.numHolder + ": " +
                (this.workable ? "" : "не ") + "рабочая, " +
                (this.active ? "" : "не ") + "активированная, " +
                "протокол T=" + this.prot +
                ", PPS1 = " + this.fd +
                ", частота тактирования " + this.fkhz + " кГц" +
                ", скорость обмена " + this.br + " бод";
    }

}
