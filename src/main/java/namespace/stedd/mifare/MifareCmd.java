package namespace.stedd.mifare;

import namespace.stedd.data.type.ExObject;
import namespace.stedd.data.type.ExoCollection;
import namespace.stedd.data.type.ExoNumber;
import namespace.stedd.data.type.bytecode.CrcType;

import java.util.Arrays;

import static namespace.stedd.mifare.RfidAnswer.MI_OK;

/**
 * Интерфейс команды Mifare.
 * @author Namespace Stedd
 */
public interface MifareCmd extends ExObject {

    /**
     * Получение типа ответа.
     * @author Namespace Stedd
     * @return тип ответа
     */
    AnswerType getAnswerType();

    /**
     * Получение адреса регистра команды.
     * @author Namespace Stedd
     * @return адрес регистра команды
     */
    byte[] getAddress();

    /**
     * Получение получаемого количества байт полезной нагрузки.
     * @author Namespace Stedd
     * @return получаемое количество байт полезной нагрузки
     */
    int getResponseDataLength();

    /**
     * Получение информации о динамических данных.
     * @author Namespace Stedd
     * @return информация о динамических данных
     */
    DynamicDataInfo getDynamicDataInfo();

    /**
     * Проверка корректности пришедшего ответа.
     * @author Namespace Stedd
     * @param response пришедший ответ
     * @return корректность пришедшего ответа
     */
    boolean isAnswerCorrect(byte... response);

    /**
     * Проверка корректности пришедшего ответа.
     * @author Namespace Stedd
     * @param cmd команда Mifare
     * @param response пришедший ответ
     * @return корректность пришедшего ответа
     */
    static boolean isAnswerCorrect(MifareCmd cmd, byte... response) {
        int cmdAddressLength = cmd.getAddress().length,   // = Начальный индекс ACK
                minAnswerLength = cmdAddressLength + cmd.getResponseDataLength();   // = Количество статических данных
        // TODO: CMD_ADDRESS
        return switch (cmd.getAnswerType()) {
            case StaticLength -> response.length == minAnswerLength;
            case DynamicLength -> {
                // Получение динамических данных и выполнение условия минимальной длины
                DynamicDataInfo dynamicDataInfo = cmd.getDynamicDataInfo();
                boolean minimalLengthCorrect = response.length >= minAnswerLength;
                // Если динамические данные пока не актуальны к использованию
                if (!dynamicDataInfo.actual) {
                    // Возвращаем только условие минимальной длины
                    yield minimalLengthCorrect;
                }
                // И если длины пришедших данных недостаточно для минимального
                if (!minimalLengthCorrect) {
                    // Возвращаем непрохождение проверки
                    yield false;
                }
                // Или продолжаем анализ...
                int ordinal = dynamicDataInfo.ordinal;
                int lengthOfDataLength = dynamicDataInfo.lengthOfDataLength;
                // Длина обязательных данных, без учёта массива полезной нагрузки:
                // длина адреса команды + порядковый номер как количество данных до него + указанная длина указания длины полезных данных
                int mainDataLength = cmd.getAddress().length + (ordinal - 1) + lengthOfDataLength;
                // Если порядковый номер начала динамических данных
                // (с учётом адреса команды и количества динамических данных)
                // выходит за пределы массива
                if (mainDataLength > response.length) {
                    // То такие динамические данные нам не подходят
                    yield false;
                }
                // Определение количества динамических данных
                int dataLength = ExoNumber.toInteger(Arrays.copyOfRange(response, ordinal, mainDataLength));
                // Возвращаем проверку длин массивов
                yield response.length - mainDataLength == dataLength;
            }
        } && response[cmdAddressLength] == MI_OK.getCode();
    }

    /**
     * Оборачивание команды в читаемый считывателем вид.
     * @author Namespace Stedd
     * @param data оборачиваемая команда
     * @return упакованная команда для считывателя
     */
    static byte[] wrap(byte... data) {
        byte[] prefix = { (byte) 0xfd }, suffix = { (byte) 0xfe };
        data = ExoCollection.mergeArrays(
                new byte[] { 0x00, 0x00 },
                data
        );
        byte[] crc = CrcType.CRC16CCITT.calculate(false, data);
        data = ExoCollection.mergeArrays(data, crc);
        data = ExoCollection.mergeArrays(prefix, data);
        return ExoCollection.mergeArrays(data, suffix);
    }

    /**
     * Разворачивание команды в читаемый вид.
     * @author Namespace Stedd
     * @param data пришедший со считывателя ответ
     * @return развёрнутая команда
     */
    static byte[] unwrap(byte... data) {
        // Если команда не подходит для разворачивания, то возвращаем пустой массив
        if (data.length < 5 || data[0] != (byte) 0xfd || data[data.length - 1] != (byte) 0xfe) {
            return new byte[0];
        }
        // Иначе, проверяем целостность данных
        byte[] calculatedCrc = CrcType.CRC16CCITT.calculate(
                false,
                Arrays.copyOfRange(data, 1, data.length - 4)
        );
        byte[] factCrc = new byte[] {
                data[data.length - 3],   // Старшая часть CRC
                data[data.length - 2]   // Младшая часть CRC
        };
        // И если данные не целостны, то возвращаем пустой массив
        if (!Arrays.equals(calculatedCrc, factCrc)) {
            return new byte[0];
        }
        // Или, возвращаем нормальный массив
        return Arrays.copyOfRange(data, 3, data.length - 3);
    }

    /**
     * Перечисление типов ответа.
     * @author Namespace Stedd
     */
    enum AnswerType {

        /**
         * Динамическое значение длины ответа.
         */
        DynamicLength,

        /**
         * Статическое значение длины ответа.
         */
        StaticLength,

        ;

    }

    /**
     * Информация о нединамических данных.
     */
    DynamicDataInfo NOT_DYNAMIC = DynamicDataInfo.of(0, 0, false);

    /**
     * Информация о динамических данных.
     * @author Namespace Stedd
     */
    class DynamicDataInfo {

        /**
         * Порядковый номер начала данных (с длиной).
         */
        protected final int ordinal;

        /**
         * Количество байт, хранящих размер динамических данных.
         */
        protected final int lengthOfDataLength;

        /**
         * Актуальность использования данных.
         */
        protected final boolean actual;

        /**
         * Создание информации о динамических данных.
         * @author Namespace Stedd
         * @param ordinal порядковый номер начала данных (с длиной)
         * @param lengthOfDataLength количество байт, хранящих размер динамических данных
         * @param actual актуальность использования данных
         */
        protected DynamicDataInfo(int ordinal, int lengthOfDataLength, boolean actual) {
            this.ordinal = ordinal;
            this.lengthOfDataLength = lengthOfDataLength;
            this.actual = actual;
        }

        /**
         * Создание информации о динамических данных.
         * @author Namespace Stedd
         * @param ordinal порядковый номер начала данных (с длиной)
         * @param lengthOfDataLength количество байт, хранящих размер динамических данных
         * @return информация о динамических данных
         */
        public static DynamicDataInfo of(int ordinal, int lengthOfDataLength) {
            return new DynamicDataInfo(ordinal, lengthOfDataLength, true);
        }

        /**
         * Создание информации о динамических данных.
         * @author Namespace Stedd
         * @param ordinal порядковый номер начала данных (с длиной)
         * @param lengthOfDataLength количество байт, хранящих размер динамических данных
         * @param actual актуальность использования данных
         * @return информация о динамических данных
         */
        public static DynamicDataInfo of(int ordinal, int lengthOfDataLength, boolean actual) {
            return new DynamicDataInfo(ordinal, lengthOfDataLength, actual);
        }

        /**
         * Получение порядкового номера начала данных (с длиной).
         * @author Namespace Stedd
         * @return порядковый номер начала данных (с длиной)
         */
        public int getOrdinal() {
            return this.ordinal;
        }

        /**
         * Получение количества байт, хранящих размер динамических данных.
         * @author Namespace Stedd
         * @return количество байт, хранящих размер динамических данных
         */
        public int getLengthOfDataLength() {
            return this.lengthOfDataLength;
        }

        /**
         * Получение актуальности использования данных.
         * @author Namespace Stedd
         * @return актуальность использования данных
         */
        public boolean isActual() {
            return this.actual;
        }

    }

}
