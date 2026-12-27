package namespace.stedd.mifare;

import namespace.stedd.data.adapter.Notify;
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
    DataInfo getDataInfo();

    /**
     * Проверка корректности пришедшего ответа.
     * @author Namespace Stedd
     * @param response пришедший ответ
     * @return корректность пришедшего ответа
     */
    default boolean isAnswerCorrect(byte... response) {
        return isAnswerCorrect(this, response);
    }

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
        // OLDTODO: CMD_ADDRESS
        return switch (cmd.getAnswerType()) {
            case StaticLength -> response.length == minAnswerLength;
            case DynamicLength -> {
                // Получение динамических данных и выполнение условия минимальной длины
                DataInfo dynamicDataInfo = cmd.getDataInfo();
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
                int ordinal = dynamicDataInfo.startDynamicDataOrdinal;
                int lengthOfDataLength = dynamicDataInfo.lengthOfDynamicDataLength;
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
                int dataLength = ExoNumber.toInteger(Arrays.copyOfRange(response, ordinal, ordinal + lengthOfDataLength));
                // Возвращаем проверку длин массивов
                // yield response.length - mainDataLength == dataLength;
                yield response.length - mainDataLength >= dataLength;
            }
        } && Arrays.equals(Arrays.copyOfRange(response, 0, cmdAddressLength), cmd.getAddress()) && response[cmdAddressLength] == MI_OK.getCode();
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
        byte[] crc = CrcType.CRC16ISO14443.calculate(true, data);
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
                true,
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
     * Вычисление абсолютного номера блока.
     * <br><br>
     * Секторы за номерами 0..31 содержат 4 блока (относительные номера 0..3).
     * <br>
     * Начиная с 32-го, сектор содержит по 16 блоков (относительные номера 0..15).
     * <br><br>
     * <ol>
     *     Абсолютный номер блока вычисляется следующим образом:
     *     <li>
     *         <абсолютный номер блока> = <номер сектора> * 4 + <номер блока в секторе>
     *     </li>
     *     <li>
     *         Если номер сектора > 32, то прибавляем (<номер сектора> - 32)*12.
     *     </li>
     * </ol>
     * // TODO: Верхний предел sector?
     * // TODO: Перенести и объединить с предыдущей функцией
     * @author Namespace Stedd
     * @param sector номер сектора
     * @param block номер блока в секторе
     * @return абсолютный номер блока
     */
    static int computeAbsoluteBlockNumber(int sector, int block) {
        // Если номера выходят за ограничения, возвращаем -1
        if (sector < 0 || block < 0 || sector <= 31 && block > 3 || 32 <= sector && block > 15) {
            return -1;
        }
        // Иначе, начинаем производить расчёт
        return 4 * sector + block + (sector > 32 ? 12 * (sector - 32) : 0);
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
     * Информация о данных ответа.
     * @author Namespace Stedd
     */
    class DataInfo {

        /**
         * Тип ответа.
         */
        protected final AnswerType type;

        /**
         * Порядковый номер начала динамических данных (с длиной).
         */
        protected final int startDynamicDataOrdinal;

        /**
         * Количество байт, хранящих размер динамических данных.
         */
        protected final int lengthOfDynamicDataLength;

        /**
         * Актуальность использования данных.
         */
        protected final boolean actual;

        /**
         * Создание информации о динамических данных.
         * @author Namespace Stedd
         * @param type тип ответа
         * @param startDynamicDataOrdinal порядковый номер начала динамических данных (с длиной) // TODO: RenameTo startDataOrdinal
         * @param lengthOfDynamicDataLength количество байт, хранящих размер динамических данных
         * @param actual актуальность использования данных
         */
        protected DataInfo(AnswerType type, int startDynamicDataOrdinal, int lengthOfDynamicDataLength, @Notify("Действует ограниченное время") boolean actual) {
            this.type = type;
            this.startDynamicDataOrdinal = startDynamicDataOrdinal;
            this.lengthOfDynamicDataLength = lengthOfDynamicDataLength;
            this.actual = actual;
        }

        /**
         * Создание информации о статических данных ответа.
         * @author Namespace Stedd
         * @return информация о статических данных
         */
        public static DataInfo ofStatic() {
            return new DataInfo(AnswerType.StaticLength, 0, 0, true);
        }

        /**
         * Создание информации о динамических данных ответа.
         * @author Namespace Stedd
         * @param dynamicDataLengthOrdinal порядковый номер начала динамических данных (с длиной)
         * @param lengthOfDynamicDataLength количество байт, хранящих размер динамических данных
         * @return информация о динамических данных
         */
        public static DataInfo ofDynamic(int dynamicDataLengthOrdinal, int lengthOfDynamicDataLength) {
            return new DataInfo(AnswerType.DynamicLength, dynamicDataLengthOrdinal, lengthOfDynamicDataLength, true);
        }

        /**
         * Создание информации о динамических данных ответа.
         * @author Namespace Stedd
         * @param dynamicDataLengthOrdinal порядковый номер начала динамических данных (с длиной)
         * @param lengthOfDynamicDataLength количество байт, хранящих размер динамических данных
         * @param actual актуальность использования данных
         * @return информация о динамических данных
         */
        public static DataInfo ofDynamic(int dynamicDataLengthOrdinal, int lengthOfDynamicDataLength, boolean actual) {
            return new DataInfo(AnswerType.DynamicLength, dynamicDataLengthOrdinal, lengthOfDynamicDataLength, actual);
        }

        /**
         * Получение типа ответа.
         * @author Namespace Stedd
         * @return тип ответа
         */
        public AnswerType getType() {
            return this.type;
        }

        /**
         * Получение порядкового номера начала динамических данных (с длиной).
         * @author Namespace Stedd
         * @return порядковый номер начала динамических данных (с длиной)
         */
        public int getStartDynamicDataOrdinal() {
            return this.startDynamicDataOrdinal;
        }

        /**
         * Получение количества байт, хранящих размер динамических данных.
         * @author Namespace Stedd
         * @return количество байт, хранящих размер динамических данных
         */
        public int getLengthOfDynamicDataLength() {
            return this.lengthOfDynamicDataLength;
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
