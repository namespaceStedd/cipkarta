package namespace.stedd.mifare.type;

import namespace.stedd.data.type.ExoCollection;
import org.checkerframework.checker.nullness.qual.NonNull;

/**
 * Информация о ключах SAM-модуля.
 *
 * @param kencNum Номер ключа шифрования.
 * @param kencVer Версия ключа шифрования.
 * @param kmacNum Номер ключа подписи.
 * @param kmacVer Версия ключа подписи.
 * @author Namespace Stedd
 */
public record SamKey(byte kencNum, byte kencVer, byte kmacNum, byte kmacVer) {

    /*
     * Duos[4*DuosCount] – указатели на пары записей ключей KencNum[1];
     * KencVer[1]; KmacNum[1]; KmacVer[1] в SAM-модуле, где Kenc – ключ
     * шифрования, Kmac – ключ подписи;
     */

    /**
     * Создание информация о ключах SAM-модуля.
     *
     * @param kencNum номер ключа шифрования
     * @param kencVer версия ключа шифрования
     * @param kmacNum номер ключа подписи
     * @param kmacVer версия ключа подписи
     * @author Namespace Stedd
     */
    public SamKey {
    }

    /**
     * Создание информация о ключах SAM-модуля.
     *
     * @param kencNum номер ключа шифрования
     * @param kencVer версия ключа шифрования
     * @param kmacNum номер ключа подписи
     * @param kmacVer версия ключа подписи
     * @return информация о ключах SAM-модуля
     * @author Namespace Stedd
     */
    public static SamKey of(byte kencNum, byte kencVer, byte kmacNum, byte kmacVer) {
        return new SamKey(kencNum, kencVer, kmacNum, kmacVer);
    }

    /**
     * Создание информация о ключах SAM-модуля.
     *
     * @param data данные о ключах
     * @return информация о ключах SAM-модуля
     * @author Namespace Stedd
     */
    public static SamKey[] of(byte[] data) {
        int length = data.length / 4 + 1;
        SamKey[] samKeys = new SamKey[length];
        data = ExoCollection.leadToLength(4 * length, data);
        for (int i = 0; i < samKeys.length; i++) {
            int coefficient = 4 * i;
            samKeys[i] = SamKey.of(
                    data[coefficient],
                    data[coefficient + 1],
                    data[coefficient + 2],
                    data[coefficient + 3]
            );
        }
        return samKeys;
    }

    /**
     * Получение номера ключа шифрования.
     *
     * @return номер ключа шифрования
     * @author Namespace Stedd
     */
    @Override
    public byte kencNum() {
        return this.kencNum;
    }

    /**
     * Получение версии ключа шифрования.
     *
     * @return версия ключа шифрования
     * @author Namespace Stedd
     */
    @Override
    public byte kencVer() {
        return this.kencVer;
    }

    /**
     * Получение номера ключа подписи.
     *
     * @return номер ключа подписи
     * @author Namespace Stedd
     */
    @Override
    public byte kmacNum() {
        return this.kmacNum;
    }

    /**
     * Получение версии ключа подписи.
     *
     * @return версия ключа подписи
     * @author Namespace Stedd
     */
    @Override
    public byte kmacVer() {
        return this.kmacVer;
    }

    /**
     * Преобразование информации о ключах SAM-модуля в строку.
     *
     * @return строчная информация о ключах SAM-модуля
     * @author Namespace Stedd
     */
    @NonNull
    @Override
    public String toString() {
        return "Ключи SAM-модуля: {KencNum=" + this.kencNum +
                "; KencVer=" + this.kencVer +
                "; KmacNum=" + this.kmacNum +
                "; KmacVer=" + this.kmacVer +
                "}";
    }

    /**
     * Преобразование информации о ключах SAM-модуля в массив байт.
     *
     * @return массив байт информации о ключах SAM-модуля
     * @author Namespace Stedd
     */
    public byte[] toBytes() {
        return new byte[]{this.kencNum, this.kencVer, this.kmacNum, this.kmacVer};
    }

    /**
     * Преобразование массива информации о ключах SAM-модуля в массив байт.
     *
     * @param samKeys массив информации о ключах SAM-модуля
     * @return массив байт информации о ключах SAM-модуля
     * @author Namespace Stedd
     */
    public static byte[] toBytes(SamKey[] samKeys) {
        byte[] data = new byte[0];
        for (SamKey samKey : samKeys) {
            data = ExoCollection.mergeArrays(data, samKey.toBytes());
        }
        return data;
    }

}
