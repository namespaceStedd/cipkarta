package namespace.stedd.mifare.plus;

import namespace.stedd.data.type.ExoByte;
import namespace.stedd.data.type.ExoCollection;

import java.util.Arrays;

/**
 * Информация о карте Mifare Plus.
 * @author Namespace Stedd
 */
public class CardPlusInfo {

    /**
     * Количество байт в UID карты.
     */
    private final int uidLength;

    /**
     * Характеристики карты.
     */
    private final byte[] piccCap;

    /**
     * Идентификатор карты
     * (4-байтовых или 7-байтовый, в зависимости от uidLength),
     * паддированный до длины 13 байт.
     */
    private final byte[] paddedUID;

    /**
     * Создание информации о карте Mifare Plus.
     * @author Namespace Stedd
     * @param uidLength количество байт в UID карты
     * @param piccCap характеристики карты
     * @param paddedUID Идентификатор карты
     *                  (4-байтовых или 7-байтовый, в зависимости от uidLength),
     *                  паддированный до длины 13 байт
     */
    public CardPlusInfo(int uidLength, byte[] piccCap, byte[] paddedUID) {
        this.uidLength = uidLength;
        this.piccCap = piccCap;
        this.paddedUID = paddedUID;
    }

    /**
     * Создание информации о карте Mifare Plus по данным, пришедшим со считывателя.
     * @author Namespace Stedd
     * @param data данные, пришедшие со считывателя
     * @return информация о карте Mifare Plus
     */
    public static CardPlusInfo of(byte[] data) {
        data = ExoCollection.leadToLength(16, data);
        return new CardPlusInfo(
                switch (data[0]) {
                    case (byte) 0x83 -> 4;
                    case 0x03 -> 7;
                    default -> 0;
                },
                Arrays.copyOfRange(data, 1, 3),
                Arrays.copyOfRange(data, 3, data.length)
        );
    }

    /**
     * Получение количества байт в UID карты.
     *
     * @return количество байт в UID карты
     * @author Namespace Stedd
     */
    public int getUidLength() {
        return this.uidLength;
    }

    /**
     * Получение характеристик карты.
     *
     * @return характеристики карты
     * @author Namespace Stedd
     */
    public byte[] getPiccCap() {
        return this.piccCap;
    }

    /**
     * Получение паддированного идентификатора карты.
     *
     * @return паддированный идентификатор карты
     * @author Namespace Stedd
     */
    public byte[] getPaddedUID() {
        return this.paddedUID;
    }

    /**
     * Преобразование информации о карте Mifare Plus в строку.
     * @author Namespace Stedd
     * @return строчная информация о карте Mifare Plus
     */
    @Override
    public String toString() {
        return "Mifare Plus: pUID=" + ExoByte.bytesToHexString(" ", this.paddedUID) +
                ", PICC=" + ExoByte.bytesToHexString(" ", this.piccCap) +
                ", Length=" + this.uidLength;
    }

    /**
     * Преобразование информации о карте Mifare Plus в массив байт.
     * @author Namespace Stedd
     * @return массив байт информации о карте Mifare Plus
     */
    public byte[] toBytes() {
        return this.toBytes(true);
    }

    /**
     * Преобразование информации о карте Mifare Plus в массив байт.
     * @author Namespace Stedd
     * @param paddedUid показатель необходимости извлечения паддированного UID
     * @return массив байт информации о карте Mifare Plus
     */
    public byte[] toBytes(boolean paddedUid) {
        return ExoCollection.mergeArrays(
                new byte[] { switch (this.uidLength) {
                    case 4 -> (byte) 0x83;
                    case 7 -> 0x03;
                    default -> 0x00;
                }},
                this.piccCap,
                ExoCollection.leadToLength(paddedUid ? this.paddedUID.length : this.uidLength, this.paddedUID)
        );
    }

    /**
     * Расширенная информация о карте Mifare Plus с SAM-модулем.
     * @author Namespace Stedd
     */
    public static class Sam extends CardPlusInfo {

        /**
         * Случайный вектор, соответствующий в SAM-модуле записи карты.
         */
        private final byte rndQ;

        /**
         * Создание расширенной информации о карте Mifare Plus с SAM-модулем.
         * @author Namespace Stedd
         * @param rndQ случайный вектор, соответствующий в SAM-модуле записи карты
         * @param uidLength Количество байт в UID карты.
         * @param piccCap   Характеристики карты.
         * @param paddedUID Идентификатор карты
         *                  (4-байтовых или 7-байтовый, в зависимости от uidLength),
         *                  паддированный до длины 13 байт.
         */
        public Sam(byte rndQ, int uidLength, byte[] piccCap, byte[] paddedUID) {
            super(uidLength, piccCap, paddedUID);
            this.rndQ = rndQ;
        }

        /**
         * Создание расширенной информации о карте Mifare Plus с SAM-модулем.
         * @author Namespace Stedd
         * @param rndQ случайный вектор, соответствующий в SAM-модуле записи карты
         * @param cardInfo информация о карте Mifare Plus
         */
        public Sam(byte rndQ, CardPlusInfo cardInfo) {
            super(cardInfo.uidLength, cardInfo.piccCap, cardInfo.paddedUID);
            this.rndQ = rndQ;
        }

        /**
         * Создание расширенной информации о карте Mifare Plus с SAM-модулем по данным, пришедшим со считывателя.
         * @author Namespace Stedd
         * @param data данные, пришедшие со считывателя
         * @return расширенная информация о карте Mifare Plus с SAM-модулем
         */
        public static Sam of(byte[] data) {
            if (data.length < 1) {
                data = ExoCollection.leadToLength(1, data);
            }
            return new Sam(data[0], CardPlusInfo.of(Arrays.copyOfRange(data, 1, data.length)));
        }

        /**
         * Получение случайного вектора, соответствующего в SAM-модуле записи карты.
         * @author Namespace Stedd
         * @return случайный вектор, соответствующий в SAM-модуле записи карты
         */
        public byte getRndQ() {
            return this.rndQ;
        }

        /**
         * Преобразование расширенной информации о карте Mifare Plus с SAM-модулем в строку.
         * @author Namespace Stedd
         * @return строчная расширенной информация о карте Mifare Plus с SAM-модулем
         */
        @Override
        public String toString() {
            return super.toString() + ", RndQ=" + ExoByte.bytesToHexString(this.rndQ);
        }

    }

}
