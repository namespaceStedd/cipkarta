package namespace.stedd.mifare.type;

import namespace.stedd.mifare.plus.SlType;

/**
 * Класс перечислений различных аутентификаций.
 * @author Namespace Stedd
 */
public interface AuthenticationType {

    /**
     * Получение кода аутентификации.
     * @author Namespace Stedd
     * @return код аутентификации
     */
    byte getCode();

    /**
     * Перечисление типов аутентификации считывателя.
     * @author Namespace Stedd
     */
    enum Reader implements AuthenticationType {

        /**
         * Сброс аутентификации.
         */
        Reset((byte) 0x00),

        /**
         * Аутентификация.
         */
        Authentication((byte) 0xaa),

        ;

        /**
         * Код аутентификации.
         */
        private final byte code;

        /**
         * Создание типа аутентификации.
         * @author Namespace Stedd
         * @param code тип аутентификации
         */
        Reader(byte code) {
            this.code = code;
        }

        /**
         * Получение типа аутентификации.
         * @author Namespace Stedd
         * @return тип аутентификации
         */
        @Override
        public byte getCode() {
            return this.code;
        }

    }

    /**
     * Перечисление типов аутентификации карт Mifare Plus.
     * @author Namespace Stedd
     */
    enum MifarePlus implements AuthenticationType {

        /**
         * Сброс аутентификации.
         */
        Reset((byte) 0x00),

        /**
         * Первичная аутентификация.
         */
        Primary((byte) 0x01),

        /**
         * Последующая аутентификация.
         */
        Subsequent((byte) 0x0f),

        ;

        /**
         * Код типа аутентификации.
         */
        private final byte code;

        /**
         * Создание типа аутентификации.
         * @author Namespace Stedd
         * @param code код типа аутентификации
         */
        MifarePlus(byte code) {
            this.code = code;
        }

        /**
         * Получение кода типа аутентификации.
         * @author Namespace Stedd
         * @return код типа аутентификации
         */
        @Override
        public byte getCode() {
            return this.code;
        }

    }

    /**
     * Перечисление типов аутентификации SAM-модуля с Mifare Classic.
     * @author Namespace Stedd
     */
    enum SamMifareClassic implements AuthenticationType {

        /**
         * Первичная аутентификация.
         */
        First((byte) 0x01),

        /**
         * Последующая аутентификация.
         */
        Following((byte) 0x00),

        ;

        /**
         * Код аутентификации.
         */
        private final byte code;

        /**
         * Создание типа аутентификации.
         * @author Namespace Stedd
         * @param code код аутентификации
         */
        SamMifareClassic(byte code) {
            this.code = code;
        }

        /**
         * Получение кода аутентификации.
         * @author Namespace Stedd
         * @return код аутентификации
         */
        @Override
        public byte getCode() {
            return this.code;
        }

    }

    /**
     * Перечисление типов аутентификации SAM-модуля с Mifare Plus.
     * @author Namespace Stedd
     */
    enum SamMifarePlus implements AuthenticationType {

        /*
         * AuthType[1] - тип операции аутентификации
         * (0x00 – первичная,
         * 0x02 – последующая),
         * сложенный с уровнем безопасности карты
         * (0x00 - SL1,
         * 0x04 - SL2,
         * 0x0C - SL3);
         * Руководство 86 программиста
         * © 2021 Акционерное общество “МикроЭМ”
         */

        /**
         * Первичная аутентификация.
         */
        Primary((byte) 0x00),

        /**
         * Последующая аутентификация.
         */
        Subsequent((byte) 0x02),

        ;

        /**
         * Уровень безопасности карты SL1.
         */
        @Deprecated(since = "now", forRemoval = true)
        private static final byte sl1 = 0x00;

        /**
         * Уровень безопасности карты SL2.
         */
        @Deprecated(since = "now", forRemoval = true)
        private static final byte sl2 = 0x04;

        /**
         * Уровень безопасности карты SL3.
         */
        @Deprecated(since = "now", forRemoval = true)
        private static final byte sl3 = 0x0c;

        /**
         * Код типа аутентификации.
         */
        private final byte code;

        /**
         * Создание типа аутентификации.
         * @author Namespace Stedd
         * @param code код типа аутентификации
         */
        SamMifarePlus(byte code) {
            this.code = code;
        }

        /**
         * Получение кода типа аутентификации.
         * @author Namespace Stedd
         * @return код типа аутентификации
         */
        @Override
        public byte getCode() {
            return this.code;
        }

        /**
         * Получение кода типа аутентификации для указанного уровня безопасности.
         * @author Namespace Stedd
         * @param slType уровень безопасности
         * @return код типа аутентификации для указанного уровня безопасности
         */
        public byte getCode(SlType slType) {
            return (byte) (this.code + slType.getAuthenticationCode());
        }

        /**
         * Получение кода типа аутентификации для уровня безопасности SL1.
         * @author Namespace Stedd
         * @return код типа аутентификации для уровня безопасности SL1
         */
        public byte getSl1Code() {
            return this.getCode(SlType.SL1);
        }

        /**
         * Получение кода типа аутентификации для уровня безопасности SL2.
         * @author Namespace Stedd
         * @return код типа аутентификации для уровня безопасности SL2
         */
        public byte getSl2Code() {
            return this.getCode(SlType.SL1SL3);
        }

        /**
         * Получение кода типа аутентификации для уровня безопасности SL3.
         * @author Namespace Stedd
         * @return код типа аутентификации для уровня безопасности SL3
         */
        public byte getSl3Code() {
            return this.getCode(SlType.SL3);
        }

    }

}
